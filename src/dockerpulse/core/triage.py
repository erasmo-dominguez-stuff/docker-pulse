"""Deterministic parts of a remediation plan.

Everything here is computed straight from Trivy data: severity counts, the CVE
table, the package manager and the action per row. The LLM never gets the chance
to miscount, to contradict the scan or to invent a fix version for these.
"""

from collections import Counter

from dockerpulse.models import ScanResult, Vulnerability

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "unknown"]

# Label used for components baked into a compiled binary (e.g. the Go standard
# library inside a Go executable). No package manager can patch them.
COMPILED = "compiled-in"

# Trivy result Type for OS packages → package manager that patches them.
_OS_MANAGERS: dict[str, str] = {
    "alpine": "apk",
    "wolfi": "apk",
    "chainguard": "apk",
    "debian": "apt-get",
    "ubuntu": "apt-get",
    "redhat": "dnf",
    "centos": "dnf",
    "rocky": "dnf",
    "alma": "dnf",
    "fedora": "dnf",
    "oracle": "dnf",
    "amazon": "dnf",
    "photon": "tdnf",
    "cbl-mariner": "tdnf",
    "azurelinux": "tdnf",
    "opensuse-leap": "zypper",
    "suse linux enterprise server": "zypper",
}

# Trivy result Type for language ecosystems → package manager / tool.
_LANG_MANAGERS: dict[str, str] = {
    "python-pkg": "pip",
    "pip": "pip",
    "pipenv": "pip",
    "poetry": "pip",
    "uv": "pip",
    "npm": "npm",
    "yarn": "npm",
    "pnpm": "npm",
    "bun": "npm",
    "node-pkg": "npm",
    "jar": "maven",
    "pom": "maven",
    "gradle": "maven",
    "sbt": "maven",
    "bundler": "gem",
    "gemspec": "gem",
    "composer": "composer",
    "nuget": "nuget",
    "dotnet-core": "nuget",
    "cargo": "cargo",
    "gomod": "go",
}

_COMPILED_TYPES = {"gobinary", "rust-binary"}


def package_manager(pkg_type: str | None) -> str | None:
    """Return the package manager that patches *pkg_type*, or ``None`` if unknown."""
    if not pkg_type:
        return None
    key = pkg_type.lower()
    if key in _COMPILED_TYPES:
        return COMPILED
    return _OS_MANAGERS.get(key) or _LANG_MANAGERS.get(key)


def base_os_label(os_family: str | None, os_name: str | None) -> str | None:
    """Human-readable base OS, e.g. ``alpine 3.22.1``."""
    if not os_family:
        return None
    return f"{os_family} {os_name}".strip() if os_name else os_family


def os_package_manager(os_family: str | None) -> str | None:
    """Package manager of the base OS, e.g. ``apk`` for ``alpine``."""
    return _OS_MANAGERS.get(os_family.lower()) if os_family else None


def describe_user(user: str | None) -> str | None:
    """Prompt-ready description of the image USER; ``None`` when it is unknown."""
    if user is None:
        return None
    if user.strip().lower() in {"", "0", "root", "0:0", "root:root", "0:root", "root:0"}:
        return "root"
    return f"{user} (non-root)"


def action_for(vuln: Vulnerability) -> str:
    """What has to happen to remove *vuln* from the image."""
    if vuln.fixed_in is None:
        return "no fix available"
    manager = package_manager(vuln.pkg_type)
    if manager == COMPILED:
        return "rebuild with a patched release"
    if manager:
        return f"upgrade via {manager}"
    return "upgrade"


def _severity_rank(severity: str) -> int:
    key = severity.lower()
    return _SEVERITY_ORDER.index(key) if key in _SEVERITY_ORDER else len(_SEVERITY_ORDER)


def _breakdown(vulns: list[Vulnerability]) -> str:
    counts = Counter(v.severity.lower() for v in vulns)
    parts = [f"{sev.upper()} {counts[sev]}" for sev in sorted(counts, key=_severity_rank)]
    return " · ".join(parts) if parts else "none"


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def render_risk_summary(
    scan: ScanResult,
    filtered: list[Vulnerability],
    analysed: int,
) -> str:
    """Section 1 of the plan, with every number taken from the scan."""
    all_vulns = scan.vulnerabilities
    os_label = base_os_label(scan.os_family, scan.os_name)
    image = f"`{scan.target}`" + (f" (base OS: {os_label})" if os_label else "")

    with_fix = sum(1 for v in filtered if v.fixed_in is not None)
    top = min(filtered, key=lambda v: _severity_rank(v.severity)) if filtered else None

    lines = [
        "## 1 · Risk Summary",
        "",
        f"- **Image:** {image}",
        f"- **Scan:** {len(all_vulns)} vulnerabilities — {_breakdown(all_vulns)}",
        f"- **In scope:** {len(filtered)} after filters — {_breakdown(filtered)}",
        f"- **Upstream fix available:** {with_fix} of {len(filtered)}",
        f"- **Analysed below:** top {analysed} of {len(filtered)}",
    ]
    if top:
        lines.append(
            f"- **Highest severity:** {top.id} in `{top.package}` {top.current_version} "
            f"({top.severity.upper()})"
        )
    return "\n".join(lines) + "\n\n"


def render_patch_table(vulns: list[Vulnerability]) -> str:
    """Section 2 of the plan: one row per CVE, manager and action included."""
    lines = [
        "## 2 · Vulnerabilities to patch",
        "",
        "| CVE | Package | Installed | Fix | Severity | Manager | Action |",
        "|---|---|---|---|---|---|---|",
    ]
    for v in vulns:
        lines.append(
            "| "
            + " | ".join(
                [
                    _cell(v.id),
                    _cell(v.package),
                    _cell(v.current_version),
                    _cell(v.fixed_in or "—"),
                    v.severity.upper(),
                    package_manager(v.pkg_type) or "—",
                    action_for(v),
                ]
            )
            + " |"
        )
    return "\n".join(lines) + "\n\n"


def render_plan_header(scan: ScanResult, filtered: list[Vulnerability], vuln_cap: int) -> str:
    """Sections 1 and 2 of the plan: summary and CVE table, no LLM involved."""
    shown = filtered[:vuln_cap]
    return render_risk_summary(scan, filtered, len(shown)) + render_patch_table(shown)
