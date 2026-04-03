"""
Spec: src/core/trivy.py

  run_trivy_scan(target)
    - when trivy binary is in PATH            → calls _run_native, returns its output
    - when trivy missing but docker present   → calls _run_via_docker, returns its output
    - when neither binary is available        → raises RuntimeError mentioning trivy

  _run_native(target)
    - on successful subprocess exit           → returns raw stdout
    - on non-zero exit code                   → raises RuntimeError containing stderr
    - passes --format json and --quiet flags  → subprocess command includes those args

  _run_via_docker(target)
    - on successful subprocess exit           → returns raw stdout
    - on non-zero exit code                   → raises RuntimeError mentioning Docker fallback
    - invokes aquasec/trivy:latest image      → subprocess command contains that image name
"""

from unittest.mock import MagicMock, patch

import pytest

from src.core.trivy import _run_native, _run_via_docker, run_trivy_scan

_FAKE_TRIVY_JSON = '{"Results": []}'


# ---------------------------------------------------------------------------
# Dispatch logic
# ---------------------------------------------------------------------------


class TestDispatch:
    """run_trivy_scan selects the right backend based on available binaries."""

    def test_uses_native_backend_when_trivy_is_in_path(self) -> None:
        with (
            patch("src.core.trivy.shutil.which", return_value="/usr/bin/trivy"),
            patch("src.core.trivy._run_native", return_value=_FAKE_TRIVY_JSON) as mock_native,
        ):
            result = run_trivy_scan("nginx:latest")

        mock_native.assert_called_once_with("nginx:latest")
        assert result == _FAKE_TRIVY_JSON

    def test_falls_back_to_docker_when_trivy_missing(self) -> None:
        def _which(cmd: str) -> str | None:
            return None if cmd == "trivy" else "/usr/bin/docker"

        with (
            patch("src.core.trivy.shutil.which", side_effect=_which),
            patch(
                "src.core.trivy._run_via_docker", return_value=_FAKE_TRIVY_JSON
            ) as mock_docker,
        ):
            result = run_trivy_scan("nginx:latest")

        mock_docker.assert_called_once_with("nginx:latest")
        assert result == _FAKE_TRIVY_JSON

    def test_raises_when_neither_trivy_nor_docker_available(self) -> None:
        with patch("src.core.trivy.shutil.which", return_value=None):
            with pytest.raises(RuntimeError, match="trivy not found"):
                run_trivy_scan("nginx:latest")

    def test_error_message_includes_install_link(self) -> None:
        with patch("src.core.trivy.shutil.which", return_value=None):
            with pytest.raises(RuntimeError, match="aquasecurity"):
                run_trivy_scan("nginx:latest")


# ---------------------------------------------------------------------------
# Native backend
# ---------------------------------------------------------------------------


class TestNativeBackend:
    """_run_native delegates to the local trivy binary."""

    def test_returns_stdout_on_success(self) -> None:
        proc = MagicMock(returncode=0, stdout=_FAKE_TRIVY_JSON, stderr="")
        with patch("src.core.trivy.subprocess.run", return_value=proc):
            result = _run_native("nginx:latest")

        assert result == _FAKE_TRIVY_JSON

    def test_raises_on_non_zero_exit_code(self) -> None:
        proc = MagicMock(returncode=1, stdout="", stderr="image not found")
        with patch("src.core.trivy.subprocess.run", return_value=proc):
            with pytest.raises(RuntimeError, match="Trivy scan failed"):
                _run_native("bad-image:latest")

    def test_propagates_stderr_in_error_message(self) -> None:
        proc = MagicMock(returncode=2, stdout="", stderr="permission denied")
        with patch("src.core.trivy.subprocess.run", return_value=proc):
            with pytest.raises(RuntimeError, match="permission denied"):
                _run_native("nginx:latest")

    def test_command_includes_json_format_flag(self) -> None:
        proc = MagicMock(returncode=0, stdout=_FAKE_TRIVY_JSON, stderr="")
        with patch("src.core.trivy.subprocess.run", return_value=proc) as mock_run:
            _run_native("nginx:latest")

        cmd = mock_run.call_args[0][0]
        assert "--format" in cmd
        assert "json" in cmd

    def test_command_includes_quiet_flag(self) -> None:
        proc = MagicMock(returncode=0, stdout=_FAKE_TRIVY_JSON, stderr="")
        with patch("src.core.trivy.subprocess.run", return_value=proc) as mock_run:
            _run_native("nginx:latest")

        cmd = mock_run.call_args[0][0]
        assert "--quiet" in cmd

    def test_command_passes_target_image(self) -> None:
        proc = MagicMock(returncode=0, stdout=_FAKE_TRIVY_JSON, stderr="")
        with patch("src.core.trivy.subprocess.run", return_value=proc) as mock_run:
            _run_native("python:3.8-slim")

        cmd = mock_run.call_args[0][0]
        assert "python:3.8-slim" in cmd


# ---------------------------------------------------------------------------
# Docker fallback backend
# ---------------------------------------------------------------------------


class TestDockerFallback:
    """_run_via_docker runs the aquasec/trivy:latest container."""

    def test_returns_stdout_on_success(self) -> None:
        proc = MagicMock(returncode=0, stdout=_FAKE_TRIVY_JSON, stderr="")
        with patch("src.core.trivy.subprocess.run", return_value=proc):
            result = _run_via_docker("alpine:3.18")

        assert result == _FAKE_TRIVY_JSON

    def test_raises_on_non_zero_exit_code(self) -> None:
        proc = MagicMock(returncode=1, stdout="", stderr="pull access denied")
        with patch("src.core.trivy.subprocess.run", return_value=proc):
            with pytest.raises(RuntimeError, match="Docker fallback"):
                _run_via_docker("bad-image:latest")

    def test_propagates_docker_stderr_in_error(self) -> None:
        proc = MagicMock(returncode=1, stdout="", stderr="cannot connect to daemon")
        with patch("src.core.trivy.subprocess.run", return_value=proc):
            with pytest.raises(RuntimeError, match="cannot connect to daemon"):
                _run_via_docker("nginx:latest")

    def test_command_uses_aquasec_trivy_image(self) -> None:
        proc = MagicMock(returncode=0, stdout=_FAKE_TRIVY_JSON, stderr="")
        with patch("src.core.trivy.subprocess.run", return_value=proc) as mock_run:
            _run_via_docker("nginx:latest")

        cmd = mock_run.call_args[0][0]
        assert "aquasec/trivy:latest" in cmd

    def test_command_mounts_docker_socket(self) -> None:
        proc = MagicMock(returncode=0, stdout=_FAKE_TRIVY_JSON, stderr="")
        with patch("src.core.trivy.subprocess.run", return_value=proc) as mock_run:
            _run_via_docker("nginx:latest")

        cmd = mock_run.call_args[0][0]
        assert any("/var/run/docker.sock" in arg for arg in cmd)

    def test_command_passes_target_image(self) -> None:
        proc = MagicMock(returncode=0, stdout=_FAKE_TRIVY_JSON, stderr="")
        with patch("src.core.trivy.subprocess.run", return_value=proc) as mock_run:
            _run_via_docker("python:3.8-slim")

        cmd = mock_run.call_args[0][0]
        assert "python:3.8-slim" in cmd
