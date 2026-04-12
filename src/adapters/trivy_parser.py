import json

from src.schema.vulnerability import ScanResult, Vulnerability


def parse_trivy_json(raw_json: str, target: str) -> ScanResult:
    data = json.loads(raw_json)

    # Extract content-addressable digest from Trivy metadata when available.
    # RepoDigests entries look like: "python@sha256:abc123..."
    digest: str | None = None
    repo_digests = data.get("Metadata", {}).get("RepoDigests", [])
    if repo_digests:
        digest = repo_digests[0]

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

    return ScanResult(target=target, scanner="trivy", vulnerabilities=vulns, digest=digest)
