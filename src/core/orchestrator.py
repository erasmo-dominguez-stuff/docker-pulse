"""Scan → Enrich → Heal orchestration loop."""

from collections.abc import Iterator

from src.core.trivy import run_trivy_scan
from src.providers.base import AIProvider
from src.schema.vulnerability import ScanResult
from src.utils.parser import parse_trivy_json
from src.utils.prompts import load_prompt


def run_scan(target: str) -> ScanResult:
    raw = run_trivy_scan(target)
    return parse_trivy_json(raw, target)


def _build_heal_prompt(scan_result: ScanResult) -> str | None:
    """Build the user prompt for the LLM. Returns None if there are no vulnerabilities."""
    if not scan_result.vulnerabilities:
        return None

    top_vulns = scan_result.vulnerabilities[:20]
    vulns_summary = "\n".join(
        f"- {v.id} | {v.package} {v.current_version} "
            f"→ fix: {v.fixed_in or 'N/A'} | {v.severity.upper()}"
        for v in top_vulns
    )
    total = len(scan_result.vulnerabilities)
    truncation_note = f"\n(showing top 20 of {total} total)" if total > 20 else ""

    return (
        f"Image: {scan_result.target}\n\n"
        f"Vulnerabilities found:{truncation_note}\n{vulns_summary}\n\n"
        "Provide a remediation plan."
    )


def run_heal(scan_result: ScanResult, provider: AIProvider) -> str:
    """Generate a remediation plan (blocking). Used by MCP server."""
    prompt = _build_heal_prompt(scan_result)
    if prompt is None:
        return "No vulnerabilities found. Image is clean."
    return provider.complete(load_prompt("heal_system"), prompt)


def run_heal_stream(scan_result: ScanResult, provider: AIProvider) -> Iterator[str]:
    """Generate a remediation plan (streaming). Used by CLI."""
    prompt = _build_heal_prompt(scan_result)
    if prompt is None:
        yield "No vulnerabilities found. Image is clean."
        return
    yield from provider.stream_complete(load_prompt("heal_system"), prompt)
