"""
Tests for adapter layer: TrivyScanner, JsonFileScanner, trivy_parser, DockerHistoryAdapter.

Each adapter is a boundary between DockerPulse core and an external tool.
Tests verify correct delegation and error handling at these boundaries.
"""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src.schema.vulnerability import ScanResult

# ===========================================================================
# TrivyScanner._build_command
# ===========================================================================


class TestTrivyScannerBuildCommand:
    """TrivyScanner._build_command selects trivy or docker fallback."""

    def test_uses_trivy_binary_when_available(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        with patch("src.adapters.trivy_scanner.shutil.which", side_effect=lambda x: x == "trivy"):
            cmd = TrivyScanner._build_command("nginx:latest")

        assert cmd[0] == "trivy"
        assert "nginx:latest" in cmd

    def test_falls_back_to_docker_when_no_trivy(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        def which(name: str) -> str | None:
            return "/usr/bin/docker" if name == "docker" else None

        with patch("src.adapters.trivy_scanner.shutil.which", side_effect=which):
            cmd = TrivyScanner._build_command("nginx:latest")

        assert cmd[0] == "docker"
        assert "nginx:latest" in cmd

    def test_raises_when_neither_available(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        with patch("src.adapters.trivy_scanner.shutil.which", return_value=None):
            with pytest.raises(RuntimeError, match="Neither trivy nor docker"):
                TrivyScanner._build_command("nginx:latest")


# ===========================================================================
# TrivyScanner.scan
# ===========================================================================


class TestTrivyScannerScan:
    """TrivyScanner.scan runs Trivy and returns a ScanResult."""

    def test_returns_scan_result_on_success(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        trivy_json = '{"Results": [{"Target": "nginx:latest", "Vulnerabilities": null}]}'
        proc = MagicMock(returncode=0, stdout=trivy_json, stderr="")

        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/trivy"),
            patch("src.adapters.trivy_scanner.subprocess.run", return_value=proc),
        ):
            result = TrivyScanner().scan("nginx:latest")

        assert isinstance(result, ScanResult)
        assert result.target == "nginx:latest"

    def test_raises_on_trivy_failure(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        proc = MagicMock(returncode=1, stdout="", stderr="scan failed")

        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/trivy"),
            patch("src.adapters.trivy_scanner.subprocess.run", return_value=proc),
        ):
            with pytest.raises(RuntimeError, match="Trivy scan failed"):
                TrivyScanner().scan("nginx:latest")


# ===========================================================================
# TrivyScanner.is_available
# ===========================================================================


class TestTrivyScannerIsAvailable:
    """TrivyScanner.is_available checks for trivy or docker on PATH."""

    def test_true_when_trivy_exists(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        with patch("src.adapters.trivy_scanner.shutil.which", side_effect=lambda x: x == "trivy"):
            assert TrivyScanner.is_available() is True

    def test_true_when_docker_exists(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        def which(name: str) -> str | None:
            return "/usr/bin/docker" if name == "docker" else None

        with patch("src.adapters.trivy_scanner.shutil.which", side_effect=which):
            assert TrivyScanner.is_available() is True

    def test_false_when_neither_exists(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        with patch("src.adapters.trivy_scanner.shutil.which", return_value=None):
            assert TrivyScanner.is_available() is False


# ===========================================================================
# JsonFileScanner
# ===========================================================================

_TRIVY_JSON = json.dumps(
    {
        "Results": [
            {
                "Target": "nginx:latest",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-0001",
                        "PkgName": "openssl",
                        "InstalledVersion": "1.1.1",
                        "FixedVersion": "1.1.2",
                        "Severity": "HIGH",
                        "Description": "test",
                    }
                ],
            }
        ]
    }
)


class TestJsonFileScanner:
    """JsonFileScanner reads Trivy JSON from disk."""

    def test_returns_scan_result_from_file(self, tmp_path: Path) -> None:
        from src.adapters.json_file_scanner import JsonFileScanner

        f = tmp_path / "trivy.json"
        f.write_text(_TRIVY_JSON, encoding="utf-8")

        result = JsonFileScanner(str(f)).scan("nginx:latest")

        assert isinstance(result, ScanResult)
        assert result.target == "nginx:latest"
        assert len(result.vulnerabilities) == 1

    def test_raises_when_file_not_found(self) -> None:
        from src.adapters.json_file_scanner import JsonFileScanner

        with pytest.raises(FileNotFoundError, match="not found"):
            JsonFileScanner("/nonexistent/trivy.json").scan("nginx:latest")


# ===========================================================================
# trivy_parser (parse_trivy_json)
# ===========================================================================


class TestTrivyParser:
    """parse_trivy_json converts raw Trivy JSON into a ScanResult."""

    def test_empty_vulnerabilities(self) -> None:
        from src.adapters.trivy_parser import parse_trivy_json

        raw = json.dumps({"Results": [{"Target": "nginx:latest", "Vulnerabilities": None}]})
        result = parse_trivy_json(raw, "nginx:latest")

        assert result.target == "nginx:latest"
        assert result.scanner == "trivy"
        assert result.vulnerabilities == []

    def test_parses_all_fields(self) -> None:
        from src.adapters.trivy_parser import parse_trivy_json

        raw = json.dumps(
            {
                "Results": [
                    {
                        "Target": "nginx:latest",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-1234",
                                "PkgName": "openssl",
                                "InstalledVersion": "1.1.1",
                                "FixedVersion": "1.1.2",
                                "Severity": "HIGH",
                                "Description": "A buffer overflow.",
                            }
                        ],
                    }
                ]
            }
        )

        result = parse_trivy_json(raw, "nginx:latest")
        vuln = result.vulnerabilities[0]

        assert vuln.id == "CVE-2024-1234"
        assert vuln.package == "openssl"
        assert vuln.current_version == "1.1.1"
        assert vuln.fixed_in == "1.1.2"
        assert vuln.severity == "high"  # lowercased

    def test_missing_fixed_version_is_none(self) -> None:
        from src.adapters.trivy_parser import parse_trivy_json

        raw = json.dumps(
            {
                "Results": [
                    {
                        "Target": "alpine:3.10",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-9999",
                                "PkgName": "musl",
                                "InstalledVersion": "1.1.22",
                                "Severity": "CRITICAL",
                                "Description": "No fix.",
                            }
                        ],
                    }
                ]
            }
        )

        result = parse_trivy_json(raw, "alpine:3.10")
        assert result.vulnerabilities[0].fixed_in is None

    def test_aggregates_from_multiple_results(self) -> None:
        from src.adapters.trivy_parser import parse_trivy_json

        raw = json.dumps(
            {
                "Results": [
                    {
                        "Target": "os",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-1",
                                "PkgName": "libc",
                                "InstalledVersion": "2.31",
                                "FixedVersion": "2.32",
                                "Severity": "MEDIUM",
                                "Description": "libc",
                            }
                        ],
                    },
                    {
                        "Target": "python",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2",
                                "PkgName": "requests",
                                "InstalledVersion": "2.25",
                                "FixedVersion": "2.31",
                                "Severity": "LOW",
                                "Description": "requests",
                            }
                        ],
                    },
                ]
            }
        )

        result = parse_trivy_json(raw, "myapp:latest")
        assert len(result.vulnerabilities) == 2

    def test_no_results_key(self) -> None:
        from src.adapters.trivy_parser import parse_trivy_json

        result = parse_trivy_json(json.dumps({}), "scratch:latest")
        assert result.vulnerabilities == []


# ===========================================================================
# DockerHistoryAdapter
# ===========================================================================


class TestDockerHistoryAdapter:
    """DockerHistoryAdapter wraps the docker history subprocess."""

    def test_returns_stdout_on_success(self) -> None:
        from src.adapters.docker_history import DockerHistoryAdapter

        proc = MagicMock(returncode=0, stdout="IMAGE LAYER HISTORY\n...", stderr="")
        with patch("src.adapters.docker_history.subprocess.run", return_value=proc):
            result = DockerHistoryAdapter().get_history("nginx:latest")

        assert result == "IMAGE LAYER HISTORY\n..."

    def test_raises_on_failure(self) -> None:
        from src.adapters.docker_history import DockerHistoryAdapter

        proc = MagicMock(returncode=1, stdout="", stderr="image not found")
        with patch("src.adapters.docker_history.subprocess.run", return_value=proc):
            with pytest.raises(RuntimeError, match="docker history failed"):
                DockerHistoryAdapter().get_history("nonexistent:image")

    def test_command_includes_no_trunc_and_image(self) -> None:
        from src.adapters.docker_history import DockerHistoryAdapter

        proc = MagicMock(returncode=0, stdout="history", stderr="")
        with patch("src.adapters.docker_history.subprocess.run", return_value=proc) as mock_run:
            DockerHistoryAdapter().get_history("python:3.8-slim")

        cmd = mock_run.call_args[0][0]
        assert "--no-trunc" in cmd
        assert "python:3.8-slim" in cmd
