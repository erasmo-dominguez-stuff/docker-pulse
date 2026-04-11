from pathlib import Path

from src.adapters.trivy_parser import parse_trivy_json
from src.ports.scanner import Scanner
from src.schema.vulnerability import ScanResult


class JsonFileScanner(Scanner):
    """Adapter: read a pre-generated Trivy JSON file from disk."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)

    def scan(self, image: str) -> ScanResult:
        if not self._path.exists():
            raise FileNotFoundError(f"Trivy JSON file not found: {self._path}")
        raw_json = self._path.read_text(encoding="utf-8")
        return parse_trivy_json(raw_json, image)
