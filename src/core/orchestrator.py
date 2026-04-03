"""Scan → Enrich → Heal orchestration loop."""

from src.core.trivy import run_trivy_scan
from src.providers.base import AIProvider
from src.schema.vulnerability import ScanResult
from src.utils.parser import parse_trivy_json

_HEAL_SYSTEM_PROMPT = """\
You are a container security expert. Given a list of CVEs found in a Docker image,
provide a concise, actionable remediation plan:
- Which base image version to upgrade to
- Which packages to pin or update
- Specific Dockerfile changes (FROM, RUN apt-get, etc.)

Be direct and specific. Format your response with clear sections."""


def run_scan(target: str) -> ScanResult:
    raw = run_trivy_scan(target)
    return parse_trivy_json(raw, target)


def run_heal(scan_result: ScanResult, provider: AIProvider) -> str:
    if not scan_result.vulnerabilities:
        return "No vulnerabilities found. Image is clean."

    top_vulns = scan_result.vulnerabilities[:20]
    vulns_summary = "\n".join(
        f"- {v.id} | {v.package} {v.current_version} "
            f"→ fix: {v.fixed_in or 'N/A'} | {v.severity.upper()}"
        for v in top_vulns
    )
    total = len(scan_result.vulnerabilities)
    truncation_note = f"\n(showing top 20 of {total} total)" if total > 20 else ""

    user_prompt = (
        f"Image: {scan_result.target}\n\n"
        f"Vulnerabilities found:{truncation_note}\n{vulns_summary}\n\n"
        "Provide a remediation plan."
    )
    return provider.complete(_HEAL_SYSTEM_PROMPT, user_prompt)
