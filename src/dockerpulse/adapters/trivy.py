import json
import shutil
import socket
import subprocess
from pathlib import Path

from dockerpulse.models import ScanResult, Vulnerability
from dockerpulse.ports.scanner import Scanner
from dockerpulse.utils.trace import get_logger

_log = get_logger("trivy")

# ── Parser ───────────────────────────────────────────────────────────────────


def parse_trivy_json(raw_json: str, target: str) -> ScanResult:
    data = json.loads(raw_json)

    # Extract content-addressable digest from Trivy metadata when available.
    # RepoDigests entries look like: "python@sha256:abc123..."
    metadata = data.get("Metadata") or {}
    digest: str | None = None
    repo_digests = metadata.get("RepoDigests") or []
    if repo_digests:
        digest = repo_digests[0]

    # Base OS as detected by Trivy, e.g. {"Family": "alpine", "Name": "3.22.1"}
    os_meta = metadata.get("OS") or {}

    # USER from the image config. Trivy omits empty values, so absent means "unknown".
    image_config = (metadata.get("ImageConfig") or {}).get("config") or {}
    image_user = image_config.get("User")

    vulns: list[Vulnerability] = []

    for result in data.get("Results", []):
        pkg_type = result.get("Type")
        for v in result.get("Vulnerabilities") or []:
            vulns.append(
                Vulnerability(
                    id=v["VulnerabilityID"],
                    package=v["PkgName"],
                    current_version=v["InstalledVersion"],
                    fixed_in=v.get("FixedVersion"),
                    severity=v["Severity"].lower(),
                    description=v.get("Description", ""),
                    pkg_type=pkg_type,
                )
            )

    return ScanResult(
        target=target,
        scanner="trivy",
        vulnerabilities=vulns,
        digest=digest,
        os_family=os_meta.get("Family"),
        os_name=os_meta.get("Name"),
        image_user=image_user,
    )


# ── TrivyScanner helpers ─────────────────────────────────────────────────────

_NETWORK_HINTS = (
    "dial tcp",
    "connect: operation timed out",
    "connect: connection refused",
    "no such host",
    "i/o timeout",
    "tls handshake timeout",
    "connection reset by peer",
)

# Safety-net timeout (seconds) for the Trivy subprocess itself.
_TRIVY_TIMEOUT = 180


def _parse_registry(image: str) -> str:
    """Return the registry hostname from an image reference.

    Examples:
        'nginx:latest'               → 'registry-1.docker.io'
        'myregistry.io/app:1.0'      → 'myregistry.io'
        'localhost:5000/app:1.0'     → 'localhost'
    """
    ref = image.split("@")[0].split(":")[0]
    first = ref.split("/")[0]
    if "." in first or ":" in first or first == "localhost":
        return first.split(":")[0]
    return "registry-1.docker.io"


def _is_image_local(image: str) -> bool:
    """Return True if the image is already present in the local Docker daemon."""
    if not shutil.which("docker"):
        return False
    proc = subprocess.run(
        ["docker", "image", "inspect", image, "--format", "{{.Id}}"],
        capture_output=True,
        text=True,
    )
    local = proc.returncode == 0
    _log.debug("image local check: %s → %s", image, local)
    return local


def _probe_registry(host: str, timeout: float = 4.0) -> bool:
    """Return True if we can open a TCP connection to the registry on port 443."""
    try:
        with socket.create_connection((host, 443), timeout=timeout):
            _log.debug("registry probe: %s → reachable", host)
            return True
    except OSError:
        _log.debug("registry probe: %s → unreachable", host)
        return False


# ── TrivyScanner ─────────────────────────────────────────────────────────────


class TrivyScanner(Scanner):
    """Adapter: run Trivy (binary or Docker fallback) and parse the JSON output."""

    def scan(self, image: str) -> ScanResult:
        raw_json = self._run_trivy(image)
        result = parse_trivy_json(raw_json, image)
        if result.digest is None:
            result = result.model_copy(update={"digest": self._get_digest(image)})
        if result.image_user is None:
            result = result.model_copy(update={"image_user": self._get_user(image)})
        return result

    @staticmethod
    def _get_user(image: str) -> str | None:
        """Return the USER configured in *image* from the local Docker daemon.

        ``""`` means the image runs as root; ``None`` means it could not be determined.
        """
        if not shutil.which("docker"):
            return None
        proc = subprocess.run(
            ["docker", "inspect", image, "--format", "{{.Config.User}}"],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            return None
        return proc.stdout.strip()

    @staticmethod
    def _get_digest(image: str) -> str | None:
        """Return the first RepoDigest for *image* from the local Docker daemon."""
        if not shutil.which("docker"):
            return None
        proc = subprocess.run(
            ["docker", "inspect", image, "--format", "{{index .RepoDigests 0}}"],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            return None
        value = proc.stdout.strip()
        return value if value and value != "<no value>" else None

    def _run_trivy(self, image: str) -> str:
        if not _is_image_local(image):
            registry = _parse_registry(image)
            _log.debug("image not local — probing registry %s", registry)
            if not _probe_registry(registry):
                raise RuntimeError(
                    f"Registry '{registry}' is unreachable (4 s probe failed).\n\n"
                    "  Possible fixes:\n"
                    f"  1. Pull the image when you have connectivity:\n"
                    f"       docker pull {image}\n"
                    f"     Then re-run — Trivy will use the local copy.\n"
                    f"  2. Use a pre-generated report:\n"
                    f"       dockerpulse scan {image} --trivy-json /path/to/report.json\n"
                    "  3. Check your internet / VPN / proxy settings."
                )
        cmd = self._build_command(image)
        _log.debug("running: %s", " ".join(cmd))
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=_TRIVY_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise RuntimeError(
                f"Trivy timed out after {_TRIVY_TIMEOUT}s scanning '{image}'.\n"
                "  Pull the image locally first:  docker pull " + image
            )
        if proc.returncode != 0:
            stderr_lower = proc.stderr.lower()
            if any(hint in stderr_lower for hint in _NETWORK_HINTS):
                raise RuntimeError(
                    f"Cannot reach the Docker registry to pull '{image}'.\n\n"
                    "  Possible fixes:\n"
                    "  1. Pull the image first:  docker pull " + image + "\n"
                    "     Then re-run the scan — Trivy will use the local image.\n"
                    "  2. Already have a Trivy report?  Use it directly:\n"
                    "     dockerpulse scan " + image + " --trivy-json /path/to/report.json\n"
                    "  3. Check your internet / VPN / proxy settings."
                )
            raise RuntimeError(f"Trivy scan failed:\n{proc.stderr}")
        _log.debug("trivy returned %d bytes of JSON", len(proc.stdout))
        return proc.stdout

    @staticmethod
    def _build_command(image: str) -> list[str]:
        if shutil.which("trivy"):
            return ["trivy", "image", "-f", "json", "--quiet", image]
        if shutil.which("docker"):
            return [
                "docker",
                "run",
                "--rm",
                "-v",
                "/var/run/docker.sock:/var/run/docker.sock",
                "aquasec/trivy:latest",
                "image",
                "-f",
                "json",
                "--quiet",
                image,
            ]
        raise RuntimeError(
            "Neither trivy nor docker found.\n"
            "  Install trivy (brew install trivy) or provide a --trivy-json file."
        )

    @staticmethod
    def is_available() -> bool:
        """Return True if Trivy (or Docker fallback) is available."""
        return bool(shutil.which("trivy") or shutil.which("docker"))


# ── JsonFileScanner ───────────────────────────────────────────────────────────


class JsonFileScanner(Scanner):
    """Adapter: read a pre-generated Trivy JSON file from disk."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)

    def scan(self, image: str) -> ScanResult:
        if not self._path.exists():
            raise FileNotFoundError(f"Trivy JSON file not found: {self._path}")
        raw_json = self._path.read_text(encoding="utf-8")
        return parse_trivy_json(raw_json, image)
