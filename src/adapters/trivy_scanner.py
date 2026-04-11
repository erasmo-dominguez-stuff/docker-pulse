import shutil
import subprocess

from src.adapters.trivy_parser import parse_trivy_json
from src.ports.scanner import Scanner
from src.schema.vulnerability import ScanResult


class TrivyScanner(Scanner):
    """Adapter: run Trivy (binary or Docker fallback) and parse the JSON output."""

    def scan(self, image: str) -> ScanResult:
        raw_json = self._run_trivy(image)
        return parse_trivy_json(raw_json, image)

    def _run_trivy(self, image: str) -> str:
        cmd = self._build_command(image)
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"Trivy scan failed:\n{proc.stderr}")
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
