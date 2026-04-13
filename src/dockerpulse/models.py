from pydantic import BaseModel


class Vulnerability(BaseModel):
    id: str
    package: str
    current_version: str
    fixed_in: str | None
    severity: str
    description: str


class ScanResult(BaseModel):
    target: str
    scanner: str
    vulnerabilities: list[Vulnerability]
    digest: str | None = None  # e.g. "python@sha256:abc123..." — used to pin FROM in Dockerfile
