"""Scan → Enrich → Heal orchestration loop."""

from collections.abc import Iterator

from dockerpulse.core.filter import filter_vulnerabilities
from dockerpulse.core.triage import (
    base_os_label,
    describe_user,
    os_package_manager,
    package_manager,
    render_plan_header,
)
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
    os_family: str | None = None,
    os_name: str | None = None,
    image_user: str | None = None,
) -> str:
    """Build the user prompt from a pre-filtered vulnerability list."""
    top_vulns = vulns[:vuln_cap]
    total = len(vulns)
    if total > vuln_cap:
        _log.debug("vuln cap %d applied: sending %d of %d vulns to LLM", vuln_cap, vuln_cap, total)

    def _line(v: Vulnerability) -> str:
        manager = package_manager(v.pkg_type)
        suffix = f" | {manager}" if manager else ""
        return (
            f"- {v.id} | {v.package} {v.current_version} "
            f"→ fix: {v.fixed_in or 'N/A'} | {v.severity.upper()}{suffix}"
        )

    vulns_summary = "\n".join(_line(v) for v in top_vulns)
    truncation_note = f"\n(showing top {vuln_cap} of {total} total)" if total > vuln_cap else ""
    pinned_ref = f"Pinned reference: {digest}\n" if digest else ""

    os_label = base_os_label(os_family, os_name)
    os_manager = os_package_manager(os_family)
    base_os = ""
    if os_label:
        manager_note = f" (package manager: {os_manager})" if os_manager else ""
        base_os = f"Base OS: {os_label}{manager_note}\n"
    user_desc = describe_user(image_user)
    if user_desc:
        base_os += f"Image user: {user_desc}\n"

    no_fix = [v.id for v in top_vulns if v.fixed_in is None]
    no_fix_line = f"No-fix CVEs: {', '.join(no_fix) if no_fix else 'none'}"

    return (
        f"Image: {target}\n"
        f"{pinned_ref}"
        f"{base_os}"
        f"\nVulnerabilities found:{truncation_note}\n{vulns_summary}\n"
        f"{no_fix_line}\n\n"
        "Provide a remediation plan."
    )


def _heal_prompt(scan_result: ScanResult, vulns: list[Vulnerability], vuln_cap: int) -> str:
    return _build_heal_prompt(
        scan_result.target,
        vulns,
        vuln_cap,
        scan_result.digest,
        scan_result.os_family,
        scan_result.os_name,
        scan_result.image_user,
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
    prompt = _heal_prompt(scan_result, vulns, vuln_cap)
    prompt_name = _OUTPUT_PROMPT.get(output_format, "heal_system")
    answer = provider.complete(load_prompt(prompt_name), prompt)
    if prompt_name == "heal_system":
        # Sections 1-2 of the plan come from the scan, not from the model.
        return render_plan_header(scan_result, vulns, vuln_cap) + answer
    return answer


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
    prompt = _heal_prompt(scan_result, vulns, vuln_cap)
    prompt_name = _OUTPUT_PROMPT.get(output_format, "heal_system")
    if prompt_name == "heal_system":
        # Sections 1-2 of the plan come from the scan, not from the model.
        yield render_plan_header(scan_result, vulns, vuln_cap)
    yield from provider.stream_complete(load_prompt(prompt_name), prompt)
