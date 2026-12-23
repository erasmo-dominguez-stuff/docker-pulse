"""Verification loop: build the generated Dockerfile, re-scan it, report the delta.

One pass, no retries: generate (done by the caller) → build → scan → compare.
The comparison uses the same severity and fix filters as the heal that produced
the Dockerfile, so the numbers are directly comparable with what the user saw.
"""

import re
import uuid
from dataclasses import dataclass, field

from dockerpulse.core.filter import filter_vulnerabilities
from dockerpulse.models import ScanResult, Vulnerability
from dockerpulse.ports.image_builder import ImageBuilder
from dockerpulse.ports.scanner import Scanner
from dockerpulse.utils.trace import get_logger

_log = get_logger("verify")

_FENCED_DOCKERFILE = re.compile(r"```[ \t]*(?:dockerfile|docker)?[ \t]*\n(.*?)```", re.I | re.S)
_FROM_LINE = re.compile(r"^[ \t]*FROM[ \t]", re.I | re.M)
_FROM_ARGS = re.compile(r"^[ \t]*FROM[ \t]+(.+?)[ \t]*$", re.I | re.M)
# Dockerfile has no trailing comments: `FROM x  # note` is a parse error.
_FROM_TRAILING_COMMENT = re.compile(r"^([ \t]*FROM[ \t]+[^#\n]*?)[ \t]+#.*$", re.I | re.M)

_Key = tuple[str, str]


def _key(v: Vulnerability) -> _Key:
    return (v.id, v.package)


def extract_dockerfile(text: str) -> str | None:
    """Pull the Dockerfile out of an LLM answer.

    Takes the first fenced block when there is one. Otherwise takes everything
    from the first ``FROM`` line, which drops any prose the model put before it.
    A trailing comment on a ``FROM`` line (invalid in a Dockerfile) is removed.
    Returns ``None`` when no ``FROM`` line exists.
    """
    fenced = _FENCED_DOCKERFILE.search(text)
    if fenced:
        body = fenced.group(1)
    else:
        start = _FROM_LINE.search(text)
        if not start:
            return None
        body = text[start.start() :]
    body = _FROM_TRAILING_COMMENT.sub(r"\1", body.strip())
    return body + "\n" if _FROM_LINE.search(body) else None


def _split_ref(ref: str) -> tuple[str, str | None, str | None]:
    """Split an image reference into ``(name, tag, digest)``."""
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    name, tag = ref, None
    if ":" in ref.rsplit("/", 1)[-1]:  # a colon in an earlier segment is a registry port
        name, tag = ref.rsplit(":", 1)
    for prefix in ("index.docker.io/", "docker.io/"):
        name = name.removeprefix(prefix)
    return name.removeprefix("library/"), tag, digest


def check_base_image(dockerfile: str, original: ScanResult) -> str | None:
    """Return an error message unless the final ``FROM`` is the scanned image.

    A patched Dockerfile must be the scanned image plus patches. If the model
    switched to another image, a clean re-scan would prove nothing.
    """
    refs = []
    for match in _FROM_ARGS.finditer(dockerfile):
        tokens = [t for t in match.group(1).split() if not t.startswith("--")]
        if tokens:
            refs.append(tokens[0])
    if not refs:
        return "The Dockerfile has no FROM instruction."

    found = refs[-1]
    f_name, f_tag, f_digest = _split_ref(found)
    t_name, t_tag, t_digest = _split_ref(original.target)
    expected_digest = t_digest or (_split_ref(original.digest)[2] if original.digest else None)

    same = f_name == t_name
    if same and f_digest:
        same = expected_digest is None or f_digest == expected_digest
    elif same:
        same = t_digest is None and (f_tag or "latest") == (t_tag or "latest")
    if same:
        return None
    return (
        f"The model changed the base image: FROM {found} is not the scanned image "
        f"{original.target}. Nothing was built."
    )


@dataclass
class VerifyReport:
    """Outcome of building and re-scanning a generated Dockerfile."""

    tag: str
    base_image_error: str | None = None
    build_error: str | None = None
    scan_error: str | None = None
    fixed: list[Vulnerability] = field(default_factory=list)
    remaining: list[Vulnerability] = field(default_factory=list)
    introduced: list[Vulnerability] = field(default_factory=list)
    # How many of `remaining` were never sent to the LLM (vuln cap).
    not_sent: int = 0

    @property
    def ok(self) -> bool:
        return not (self.base_image_error or self.build_error or self.scan_error)


def run_verify(
    dockerfile: str,
    original: ScanResult,
    scanner: Scanner,
    builder: ImageBuilder,
    severities: list[str] | None = None,
    fix_only: bool = False,
    vuln_cap: int = 10,
) -> VerifyReport:
    """Build *dockerfile*, scan the result and compare it with *original*.

    The Dockerfile is rejected without building when its final ``FROM`` is not the
    scanned image. The temporary image is always removed, whether the build or the
    scan fails.
    """
    base_error = check_base_image(dockerfile, original)
    if base_error:
        return VerifyReport(tag="", base_image_error=base_error)

    before = filter_vulnerabilities(original.vulnerabilities, severities, fix_only)
    sent = {_key(v) for v in before[:vuln_cap]}

    tag = f"dockerpulse-verify:{uuid.uuid4().hex[:12]}"
    report = VerifyReport(tag=tag)
    try:
        try:
            builder.build(dockerfile, tag)
        except RuntimeError as exc:
            report.build_error = str(exc)
            return report
        try:
            patched = scanner.scan(tag)
        except (RuntimeError, FileNotFoundError) as exc:
            report.scan_error = str(exc)
            return report
    finally:
        builder.remove(tag)

    after = filter_vulnerabilities(patched.vulnerabilities, severities, fix_only)
    before_keys = {_key(v) for v in before}
    after_keys = {_key(v) for v in after}

    report.fixed = [v for v in before if _key(v) not in after_keys]
    report.remaining = [v for v in before if _key(v) in after_keys]
    report.introduced = [v for v in after if _key(v) not in before_keys]
    report.not_sent = sum(1 for v in report.remaining if _key(v) not in sent)
    _log.debug(
        "verify: fixed=%d remaining=%d introduced=%d not_sent=%d",
        len(report.fixed),
        len(report.remaining),
        len(report.introduced),
        report.not_sent,
    )
    return report
