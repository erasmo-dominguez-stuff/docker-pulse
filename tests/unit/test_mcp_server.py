"""
Spec: src/mcp/server.py

  trivy_scan(image)
    - runs a Trivy scan on the given image
    - returns a dict (serialised ScanResult)
    - returned dict contains 'target', 'scanner', 'vulnerabilities' keys
    - propagates RuntimeError when Trivy cannot run
    - target in the returned dict matches the requested image

  get_image_history(image)
    - runs 'docker history --no-trunc <image>'
    - returns the command stdout as a string
    - raises RuntimeError when docker history fails
    - error message includes the docker stderr output
"""

from unittest.mock import MagicMock, patch

import pytest

from src.schema.vulnerability import ScanResult, Vulnerability

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_FAKE_TRIVY_JSON = '{"Results": []}'

_EMPTY_SCAN = ScanResult(target="nginx:latest", scanner="trivy", vulnerabilities=[])

_SCAN_WITH_VULN = ScanResult(
    target="python:3.8-slim",
    scanner="trivy",
    vulnerabilities=[
        Vulnerability(
            id="CVE-2024-1234",
            package="openssl",
            current_version="1.1.1",
            fixed_in="1.1.2",
            severity="high",
            description="Buffer overflow",
        )
    ],
)


# ---------------------------------------------------------------------------
# trivy_scan MCP tool
# ---------------------------------------------------------------------------


class TestTrivyScanTool:
    """trivy_scan returns structured vulnerability data as a dict."""

    def test_returns_a_dict(self) -> None:
        from src.mcp.server import trivy_scan

        with (
            patch("src.mcp.server.run_trivy_scan", return_value=_FAKE_TRIVY_JSON),
            patch("src.mcp.server.parse_trivy_json", return_value=_EMPTY_SCAN),
        ):
            result = trivy_scan("nginx:latest")

        assert isinstance(result, dict)

    def test_dict_contains_target_key(self) -> None:
        from src.mcp.server import trivy_scan

        with (
            patch("src.mcp.server.run_trivy_scan", return_value=_FAKE_TRIVY_JSON),
            patch("src.mcp.server.parse_trivy_json", return_value=_EMPTY_SCAN),
        ):
            result = trivy_scan("nginx:latest")

        assert "target" in result

    def test_dict_contains_scanner_key(self) -> None:
        from src.mcp.server import trivy_scan

        with (
            patch("src.mcp.server.run_trivy_scan", return_value=_FAKE_TRIVY_JSON),
            patch("src.mcp.server.parse_trivy_json", return_value=_EMPTY_SCAN),
        ):
            result = trivy_scan("nginx:latest")

        assert "scanner" in result

    def test_dict_contains_vulnerabilities_key(self) -> None:
        from src.mcp.server import trivy_scan

        with (
            patch("src.mcp.server.run_trivy_scan", return_value=_FAKE_TRIVY_JSON),
            patch("src.mcp.server.parse_trivy_json", return_value=_EMPTY_SCAN),
        ):
            result = trivy_scan("nginx:latest")

        assert "vulnerabilities" in result

    def test_target_matches_requested_image(self) -> None:
        from src.mcp.server import trivy_scan

        scan = ScanResult(target="python:3.8-slim", scanner="trivy", vulnerabilities=[])
        with (
            patch("src.mcp.server.run_trivy_scan", return_value=_FAKE_TRIVY_JSON),
            patch("src.mcp.server.parse_trivy_json", return_value=scan),
        ):
            result = trivy_scan("python:3.8-slim")

        assert result["target"] == "python:3.8-slim"

    def test_vulnerabilities_is_a_list(self) -> None:
        from src.mcp.server import trivy_scan

        with (
            patch("src.mcp.server.run_trivy_scan", return_value=_FAKE_TRIVY_JSON),
            patch("src.mcp.server.parse_trivy_json", return_value=_SCAN_WITH_VULN),
        ):
            result = trivy_scan("python:3.8-slim")

        assert isinstance(result["vulnerabilities"], list)

    def test_propagates_runtime_error_from_trivy(self) -> None:
        from src.mcp.server import trivy_scan

        with patch(
            "src.mcp.server.run_trivy_scan",
            side_effect=RuntimeError("trivy not found"),
        ):
            with pytest.raises(RuntimeError, match="trivy not found"):
                trivy_scan("nginx:latest")

    def test_calls_run_trivy_scan_with_image(self) -> None:
        from src.mcp.server import trivy_scan

        with (
            patch(
                "src.mcp.server.run_trivy_scan", return_value=_FAKE_TRIVY_JSON
            ) as mock_trivy,
            patch("src.mcp.server.parse_trivy_json", return_value=_EMPTY_SCAN),
        ):
            trivy_scan("alpine:3.18")

        mock_trivy.assert_called_once_with("alpine:3.18")


# ---------------------------------------------------------------------------
# get_image_history MCP tool
# ---------------------------------------------------------------------------


class TestGetImageHistoryTool:
    """get_image_history returns Docker layer history as a string."""

    def test_returns_stdout_on_success(self) -> None:
        from src.mcp.server import get_image_history

        proc = MagicMock(returncode=0, stdout="IMAGE LAYER HISTORY\n...", stderr="")
        with patch("src.mcp.server.subprocess.run", return_value=proc):
            result = get_image_history("nginx:latest")

        assert result == "IMAGE LAYER HISTORY\n..."

    def test_raises_runtime_error_on_docker_failure(self) -> None:
        from src.mcp.server import get_image_history

        proc = MagicMock(returncode=1, stdout="", stderr="image not found")
        with patch("src.mcp.server.subprocess.run", return_value=proc):
            with pytest.raises(RuntimeError):
                get_image_history("nonexistent:image")

    def test_error_message_includes_docker_stderr(self) -> None:
        from src.mcp.server import get_image_history

        proc = MagicMock(returncode=1, stdout="", stderr="pull access denied")
        with patch("src.mcp.server.subprocess.run", return_value=proc):
            with pytest.raises(RuntimeError, match="pull access denied"):
                get_image_history("private:image")

    def test_command_uses_no_trunc_flag(self) -> None:
        from src.mcp.server import get_image_history

        proc = MagicMock(returncode=0, stdout="history", stderr="")
        with patch("src.mcp.server.subprocess.run", return_value=proc) as mock_run:
            get_image_history("nginx:latest")

        cmd = mock_run.call_args[0][0]
        assert "--no-trunc" in cmd

    def test_command_passes_image_name(self) -> None:
        from src.mcp.server import get_image_history

        proc = MagicMock(returncode=0, stdout="history", stderr="")
        with patch("src.mcp.server.subprocess.run", return_value=proc) as mock_run:
            get_image_history("python:3.8-slim")

        cmd = mock_run.call_args[0][0]
        assert "python:3.8-slim" in cmd
