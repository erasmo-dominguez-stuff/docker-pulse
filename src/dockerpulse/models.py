from pydantic import BaseModel


class Vulnerability(BaseModel):
    id: str
    package: str
    current_version: str
    fixed_in: str | None
    severity: str
    description: str
    # Trivy result type, e.g. "alpine", "debian", "gobinary", "npm". Tells which
    # package manager (if any) can patch the package.
    pkg_type: str | None = None


class ScanResult(BaseModel):
    target: str
    scanner: str
    vulnerabilities: list[Vulnerability]
    digest: str | None = None  # e.g. "python@sha256:abc123..." — used to pin FROM in Dockerfile
    os_family: str | None = None  # e.g. "alpine", "debian" — from Trivy metadata
    os_name: str | None = None  # e.g. "3.22.1"
    # USER the image runs as: None = unknown, "" = root, otherwise e.g. "12345" or "app".
    image_user: str | None = None
