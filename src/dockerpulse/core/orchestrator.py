"""Scan → Enrich → Heal orchestration loop."""

from collections.abc import Iterator

from dockerpulse.core.filter import filter_vulnerabilities
from dockerpulse.models import ScanResult, Vulnerability
from dockerpulse.ports.ai_provider import AIProvider
from dockerpulse.ports.scanner import Scanner
from dockerpulse.utils.prompts import load_prompt
from dockerpulse.utils.trace import get_logger

_log = get_logger("orchestrator")

# Maps --output values to their system prompt files in src/prompts/
_OUTPUT_PROMPT: dict[str, str] = {
    "plan": "heal_system",
    "dockerfile": "heal_dockerfile",
    "commands": "heal_commands",
}

_NO_VULNS_MSG = "No vulnerabilities found matching the given filters. Image is clean."


def run_scan(scanner: Scanner, image: str) -> ScanResult:
    """Scan an image using the provided Scanner adapter."""
    _log.debug("run_scan: image=%s", image)
    result = scanner.scan(image)
    _log.debug("run_scan: found %d vulnerabilities", len(result.vulnerabilities))
    return result


def _build_heal_prompt(
    target: str,
    vulns: list[Vulnerability],
    vuln_cap: int = 10,
    digest: str | None = None,
) -> str:
    """Build the user prompt from a pre-filtered vulnerability list."""
    top_vulns = vulns[:vuln_cap]
    total = len(vulns)
    if total > vuln_cap:
        _log.debug("vuln cap %d applied: sending %d of %d vulns to LLM", vuln_cap, vuln_cap, total)
    vulns_summary = "\n".join(
        f"- {v.id} | {v.package} {v.current_version} "
        f"→ fix: {v.fixed_in or 'N/A'} | {v.severity.upper()}"
        for v in top_vulns
    )
    truncation_note = f"\n(showing top {vuln_cap} of {total} total)" if total > vuln_cap else ""
    pinned_ref = f"Pinned reference: {digest}\n" if digest else ""

    return (
        f"Image: {target}\n"
        f"{pinned_ref}"
        f"\nVulnerabilities found:{truncation_note}\n{vulns_summary}\n\n"
        "Provide a remediation plan."
    )


def run_heal(
    scan_result: ScanResult,
    provider: AIProvider,
    severities: list[str] | None = None,
    fix_only: bool = False,
    output_format: str = "plan",
    vuln_cap: int = 10,
) -> str:
    """Generate a remediation plan (blocking). Used by MCP server."""
    vulns = filter_vulnerabilities(scan_result.vulnerabilities, severities, fix_only)
    _log.debug(
        "run_heal: %d vulns after filter (severities=%s fix_only=%s)",
        len(vulns),
        severities,
        fix_only,
    )
    if not vulns:
        return _NO_VULNS_MSG
    prompt = _build_heal_prompt(scan_result.target, vulns, vuln_cap, scan_result.digest)
    prompt_name = _OUTPUT_PROMPT.get(output_format, "heal_system")
    return provider.complete(load_prompt(prompt_name), prompt)


def run_heal_stream(
    scan_result: ScanResult,
    provider: AIProvider,
    severities: list[str] | None = None,
    fix_only: bool = False,
    output_format: str = "plan",
    vuln_cap: int = 10,
) -> Iterator[str]:
    """Generate a remediation plan (streaming). Used by CLI."""
    vulns = filter_vulnerabilities(scan_result.vulnerabilities, severities, fix_only)
    _log.debug("run_heal_stream: %d vulns after filter", len(vulns))
    if not vulns:
        yield _NO_VULNS_MSG
        return
    prompt = _build_heal_prompt(scan_result.target, vulns, vuln_cap, scan_result.digest)
    prompt_name = _OUTPUT_PROMPT.get(output_format, "heal_system")
    yield from provider.stream_complete(load_prompt(prompt_name), prompt)
