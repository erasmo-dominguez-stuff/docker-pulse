"""
Tests for adapter layer: TrivyScanner, JsonFileScanner, trivy_parser, DockerHistoryAdapter.

Each adapter is a boundary between DockerPulse core and an external tool.
Tests verify correct delegation and error handling at these boundaries.
"""

import json
import subprocess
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


class TestParseRegistry:
    """_parse_registry extracts the correct hostname from an image reference."""

    def test_official_image_returns_docker_hub(self) -> None:
        from src.adapters.trivy_scanner import _parse_registry

        assert _parse_registry("nginx:latest") == "registry-1.docker.io"
        assert _parse_registry("python:3.8-slim") == "registry-1.docker.io"

    def test_custom_registry_with_dot(self) -> None:
        from src.adapters.trivy_scanner import _parse_registry

        assert _parse_registry("myregistry.io/app:1.0") == "myregistry.io"

    def test_localhost_registry(self) -> None:
        from src.adapters.trivy_scanner import _parse_registry

        assert _parse_registry("localhost:5000/app:1.0") == "localhost"

    def test_registry_with_port_strips_port(self) -> None:
        from src.adapters.trivy_scanner import _parse_registry

        assert _parse_registry("registry.example.com:5000/image:tag") == "registry.example.com"


class TestIsImageLocal:
    """_is_image_local returns True only when docker inspect succeeds."""

    def test_returns_true_when_image_found(self) -> None:
        from src.adapters.trivy_scanner import _is_image_local

        proc = MagicMock(returncode=0, stdout="sha256:abc123")
        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/docker"),
            patch("src.adapters.trivy_scanner.subprocess.run", return_value=proc),
        ):
            assert _is_image_local("nginx:latest") is True

    def test_returns_false_when_image_not_found(self) -> None:
        from src.adapters.trivy_scanner import _is_image_local

        proc = MagicMock(returncode=1, stdout="", stderr="No such image")
        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/docker"),
            patch("src.adapters.trivy_scanner.subprocess.run", return_value=proc),
        ):
            assert _is_image_local("ghost:latest") is False

    def test_returns_false_when_docker_not_available(self) -> None:
        from src.adapters.trivy_scanner import _is_image_local

        with patch("src.adapters.trivy_scanner.shutil.which", return_value=None):
            assert _is_image_local("nginx:latest") is False


class TestTrivyScannerScan:
    """TrivyScanner.scan runs Trivy and returns a ScanResult."""

    def _make_scan_with_local_image(self, trivy_stdout: str) -> ScanResult:
        """Helper: image is local → skip registry probe, run Trivy."""
        from src.adapters.trivy_scanner import TrivyScanner

        inspect_ok = MagicMock(returncode=0, stdout="sha256:abc")
        trivy_ok = MagicMock(returncode=0, stdout=trivy_stdout, stderr="")

        def fake_run(cmd, **_kwargs):
            return inspect_ok if "inspect" in cmd else trivy_ok

        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/trivy"),
            patch("src.adapters.trivy_scanner.subprocess.run", side_effect=fake_run),
        ):
            return TrivyScanner().scan("nginx:latest")

    def test_returns_scan_result_on_success(self) -> None:
        trivy_json = '{"Results": [{"Target": "nginx:latest", "Vulnerabilities": null}]}'
        result = self._make_scan_with_local_image(trivy_json)
        assert isinstance(result, ScanResult)
        assert result.target == "nginx:latest"

    def test_fast_fail_when_registry_unreachable(self) -> None:
        """Image not local + registry probe fails → error in ~4 s, not minutes."""
        from src.adapters.trivy_scanner import TrivyScanner

        inspect_fail = MagicMock(returncode=1, stdout="", stderr="No such image")

        def fake_run(cmd, **_kwargs):
            return inspect_fail

        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/trivy"),
            patch("src.adapters.trivy_scanner.subprocess.run", side_effect=fake_run),
            patch("src.adapters.trivy_scanner._probe_registry", return_value=False),
        ):
            with pytest.raises(RuntimeError, match="unreachable"):
                TrivyScanner().scan("python:3.8-slim")

    def test_proceeds_when_image_is_local(self) -> None:
        """Image already local → no registry probe, scan runs normally."""
        from src.adapters.trivy_scanner import TrivyScanner

        trivy_json = '{"Results": [{"Target": "python:3.8-slim", "Vulnerabilities": null}]}'
        inspect_ok = MagicMock(returncode=0, stdout="sha256:abc")
        trivy_ok = MagicMock(returncode=0, stdout=trivy_json, stderr="")

        def fake_run(cmd, **_kwargs):
            return inspect_ok if "inspect" in cmd else trivy_ok

        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/trivy"),
            patch("src.adapters.trivy_scanner.subprocess.run", side_effect=fake_run),
            patch("src.adapters.trivy_scanner._probe_registry") as mock_probe,
        ):
            result = TrivyScanner().scan("python:3.8-slim")

        mock_probe.assert_not_called()
        assert result.target == "python:3.8-slim"

    def test_raises_on_subprocess_timeout(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        inspect_ok = MagicMock(returncode=0, stdout="sha256:abc")

        def fake_run(cmd, **_kwargs):
            if "inspect" in cmd:
                return inspect_ok
            raise subprocess.TimeoutExpired(cmd, 180)

        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/trivy"),
            patch("src.adapters.trivy_scanner.subprocess.run", side_effect=fake_run),
        ):
            with pytest.raises(RuntimeError, match="timed out"):
                TrivyScanner().scan("nginx:latest")

    def test_raises_on_trivy_failure(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        inspect_ok = MagicMock(returncode=0, stdout="sha256:abc")
        trivy_fail = MagicMock(returncode=1, stdout="", stderr="scan failed")

        def fake_run(cmd, **_kwargs):
            return inspect_ok if "inspect" in cmd else trivy_fail

        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/trivy"),
            patch("src.adapters.trivy_scanner.subprocess.run", side_effect=fake_run),
        ):
            with pytest.raises(RuntimeError, match="Trivy scan failed"):
                TrivyScanner().scan("nginx:latest")

    def test_raises_friendly_message_on_network_timeout(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        inspect_ok = MagicMock(returncode=0, stdout="sha256:abc")
        trivy_fail = MagicMock(
            returncode=1,
            stdout="",
            stderr="dial tcp 172.64.66.1:443: connect: operation timed out",
        )

        def fake_run(cmd, **_kwargs):
            return inspect_ok if "inspect" in cmd else trivy_fail

        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/trivy"),
            patch("src.adapters.trivy_scanner.subprocess.run", side_effect=fake_run),
        ):
            with pytest.raises(RuntimeError, match="Cannot reach the Docker registry"):
                TrivyScanner().scan("python:3.8-slim")

    def test_raises_friendly_message_on_dns_failure(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        inspect_ok = MagicMock(returncode=0, stdout="sha256:abc")
        trivy_fail = MagicMock(returncode=1, stdout="", stderr="no such host registry-1.docker.io")

        def fake_run(cmd, **_kwargs):
            return inspect_ok if "inspect" in cmd else trivy_fail

        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/trivy"),
            patch("src.adapters.trivy_scanner.subprocess.run", side_effect=fake_run),
        ):
            with pytest.raises(RuntimeError, match="Cannot reach the Docker registry"):
                TrivyScanner().scan("alpine:latest")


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

    def test_extracts_digest_from_metadata(self) -> None:
        from src.adapters.trivy_parser import parse_trivy_json

        raw = json.dumps(
            {
                "Metadata": {"RepoDigests": ["python@sha256:deadbeef1234"]},
                "Results": [],
            }
        )
        result = parse_trivy_json(raw, "python:3.8-slim")
        assert result.digest == "python@sha256:deadbeef1234"

    def test_digest_is_none_when_metadata_absent(self) -> None:
        from src.adapters.trivy_parser import parse_trivy_json

        result = parse_trivy_json(json.dumps({"Results": []}), "python:3.8-slim")
        assert result.digest is None

    def test_digest_is_none_when_repo_digests_empty(self) -> None:
        from src.adapters.trivy_parser import parse_trivy_json

        raw = json.dumps({"Metadata": {"RepoDigests": []}, "Results": []})
        result = parse_trivy_json(raw, "python:3.8-slim")
        assert result.digest is None


# ===========================================================================
# TrivyScanner._get_digest
# ===========================================================================


class TestGetDigest:
    """TrivyScanner._get_digest falls back to docker inspect for the digest."""

    def test_returns_digest_on_success(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        proc = MagicMock(returncode=0, stdout="python@sha256:abc123\n")
        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/docker"),
            patch("src.adapters.trivy_scanner.subprocess.run", return_value=proc),
        ):
            assert TrivyScanner._get_digest("python:3.8-slim") == "python@sha256:abc123"

    def test_returns_none_when_docker_unavailable(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        with patch("src.adapters.trivy_scanner.shutil.which", return_value=None):
            assert TrivyScanner._get_digest("python:3.8-slim") is None

    def test_returns_none_on_inspect_failure(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        proc = MagicMock(returncode=1, stdout="")
        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/docker"),
            patch("src.adapters.trivy_scanner.subprocess.run", return_value=proc),
        ):
            assert TrivyScanner._get_digest("local-build:latest") is None

    def test_returns_none_for_no_value_sentinel(self) -> None:
        """docker inspect returns '<no value>' for locally-built images with no registry push."""
        from src.adapters.trivy_scanner import TrivyScanner

        proc = MagicMock(returncode=0, stdout="<no value>\n")
        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/docker"),
            patch("src.adapters.trivy_scanner.subprocess.run", return_value=proc),
        ):
            assert TrivyScanner._get_digest("local-build:latest") is None

    def test_scan_uses_trivy_digest_when_present(self) -> None:
        """Digest from Trivy metadata takes priority; _get_digest should not be called."""
        from src.adapters.trivy_scanner import TrivyScanner

        trivy_json = json.dumps(
            {
                "Metadata": {"RepoDigests": ["python@sha256:from_trivy"]},
                "Results": [],
            }
        )
        inspect_ok = MagicMock(returncode=0, stdout="sha256:localid")
        trivy_ok = MagicMock(returncode=0, stdout=trivy_json, stderr="")

        def fake_run(cmd, **_kwargs):
            return inspect_ok if "inspect" in cmd else trivy_ok

        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/trivy"),
            patch("src.adapters.trivy_scanner.subprocess.run", side_effect=fake_run),
        ):
            result = TrivyScanner().scan("python:3.8-slim")

        assert result.digest == "python@sha256:from_trivy"

    def test_scan_falls_back_to_inspect_when_trivy_has_no_digest(self) -> None:
        from src.adapters.trivy_scanner import TrivyScanner

        trivy_json = json.dumps({"Results": []})  # no Metadata/RepoDigests
        inspect_ok = MagicMock(returncode=0, stdout="sha256:localid")  # _is_image_local
        inspect_digest = MagicMock(returncode=0, stdout="python@sha256:from_inspect\n")
        trivy_ok = MagicMock(returncode=0, stdout=trivy_json, stderr="")

        call_count = {"inspect": 0}

        def fake_run(cmd, **_kwargs):
            if "inspect" in cmd and "--format" in cmd:
                call_count["inspect"] += 1
                if call_count["inspect"] == 1:
                    return inspect_ok  # _is_image_local call
                return inspect_digest  # _get_digest call
            return trivy_ok

        with (
            patch("src.adapters.trivy_scanner.shutil.which", return_value="/usr/bin/trivy"),
            patch("src.adapters.trivy_scanner.subprocess.run", side_effect=fake_run),
        ):
            result = TrivyScanner().scan("python:3.8-slim")

        assert result.digest == "python@sha256:from_inspect"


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
