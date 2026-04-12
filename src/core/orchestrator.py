"""Scan → Enrich → Heal orchestration loop."""

from collections.abc import Iterator

from src.core.filter import filter_vulnerabilities
from src.ports.ai_provider import AIProvider
from src.ports.scanner import Scanner
from src.schema.vulnerability import ScanResult, Vulnerability
from src.utils.prompts import load_prompt

# Maps --output values to their system prompt files in src/prompts/
_OUTPUT_PROMPT: dict[str, str] = {
    "plan": "heal_system",
    "dockerfile": "heal_dockerfile",
    "commands": "heal_commands",
}

_NO_VULNS_MSG = "No vulnerabilities found matching the given filters. Image is clean."


def run_scan(scanner: Scanner, image: str) -> ScanResult:
    """Scan an image using the provided Scanner adapter."""
    return scanner.scan(image)


_VULN_CAP = 10  # keep prompts small — models OOM on large contexts


def _build_heal_prompt(target: str, vulns: list[Vulnerability]) -> str:
    """Build the user prompt from a pre-filtered vulnerability list."""
    top_vulns = vulns[:_VULN_CAP]
    vulns_summary = "\n".join(
        f"- {v.id} | {v.package} {v.current_version} "
        f"→ fix: {v.fixed_in or 'N/A'} | {v.severity.upper()}"
        for v in top_vulns
    )
    total = len(vulns)
    truncation_note = f"\n(showing top {_VULN_CAP} of {total} total)" if total > _VULN_CAP else ""

    return (
        f"Image: {target}\n\n"
        f"Vulnerabilities found:{truncation_note}\n{vulns_summary}\n\n"
        "Provide a remediation plan."
    )


def run_heal(
    scan_result: ScanResult,
    provider: AIProvider,
    severities: list[str] | None = None,
    fix_only: bool = False,
    output_format: str = "plan",
) -> str:
    """Generate a remediation plan (blocking). Used by MCP server."""
    vulns = filter_vulnerabilities(scan_result.vulnerabilities, severities, fix_only)
    if not vulns:
        return _NO_VULNS_MSG
    prompt = _build_heal_prompt(scan_result.target, vulns)
    prompt_name = _OUTPUT_PROMPT.get(output_format, "heal_system")
    return provider.complete(load_prompt(prompt_name), prompt)


def run_heal_stream(
    scan_result: ScanResult,
    provider: AIProvider,
    severities: list[str] | None = None,
    fix_only: bool = False,
    output_format: str = "plan",
) -> Iterator[str]:
    """Generate a remediation plan (streaming). Used by CLI."""
    vulns = filter_vulnerabilities(scan_result.vulnerabilities, severities, fix_only)
    if not vulns:
        yield _NO_VULNS_MSG
        return
    prompt = _build_heal_prompt(scan_result.target, vulns)
    prompt_name = _OUTPUT_PROMPT.get(output_format, "heal_system")
    yield from provider.stream_complete(load_prompt(prompt_name), prompt)
