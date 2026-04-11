import json

from src.schema.vulnerability import ScanResult, Vulnerability


def parse_trivy_json(raw_json: str, target: str) -> ScanResult:
    data = json.loads(raw_json)
    vulns: list[Vulnerability] = []

    for result in data.get("Results", []):
        for v in result.get("Vulnerabilities") or []:
            vulns.append(
                Vulnerability(
                    id=v["VulnerabilityID"],
                    package=v["PkgName"],
                    current_version=v["InstalledVersion"],
                    fixed_in=v.get("FixedVersion"),
                    severity=v["Severity"].lower(),
                    description=v.get("Description", ""),
                )
            )

    return ScanResult(target=target, scanner="trivy", vulnerabilities=vulns)
