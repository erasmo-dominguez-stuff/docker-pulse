"""
Tests for the CLI layer (src/cli/main.py).

The CLI is a thin presentation layer — it parses arguments, calls core
functions, and formats output with Rich. These tests verify correct
wiring, argument cascading from config, error display, and user feedback.
All external calls (Trivy, Ollama, network) are mocked.
"""

from unittest.mock import MagicMock, patch

import pytest
import typer.testing

from dockerpulse.cli.main import app
from dockerpulse.models import ScanResult, Vulnerability

runner = typer.testing.CliRunner()


@pytest.fixture(autouse=True)
def _reset_cached_config():
    """Clear the module-level cached config between tests."""
    import dockerpulse.cli.main as cli_mod

    cli_mod._cfg = None
    yield
    cli_mod._cfg = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _vuln(
    cve_id: str = "CVE-2024-0001",
    severity: str = "high",
    fixed_in: str | None = "1.1.2",
) -> Vulnerability:
    return Vulnerability(
        id=cve_id,
        package="openssl",
        current_version="1.1.1",
        fixed_in=fixed_in,
        severity=severity,
        description="Test vulnerability",
    )


def _scan(target: str = "nginx:latest", vulns: list[Vulnerability] | None = None) -> ScanResult:
    return ScanResult(
        target=target,
        scanner="trivy",
        vulnerabilities=vulns or [],
    )


def _scan_with_vulns(target: str = "nginx:latest") -> ScanResult:
    return _scan(
        target=target,
        vulns=[
            _vuln("CVE-CRIT-1", "critical", "2.0"),
            _vuln("CVE-HIGH-1", "high", "1.2"),
            _vuln("CVE-MED-1", "medium", None),
            _vuln("CVE-LOW-1", "low", "3.0"),
        ],
    )


def _default_config():
    """Return a config with built-in defaults (matches load_config() with no files/env)."""
    from dockerpulse.config import DockerPulseConfig

    return DockerPulseConfig(
        model="deepseek-coder:6.7b",
        severity=None,
        fix_only=False,
        output="plan",
        ollama_base_url="http://localhost:11434/v1",
        server_port=8000,
        vuln_cap=10,
        provider_base_url=None,
        provider_api_key=None,
    )


# ---------------------------------------------------------------------------
# _parse_severities
# ---------------------------------------------------------------------------


class TestParseSeverities:
    """The severity parser normalises comma-separated input."""

    def test_returns_none_when_empty(self) -> None:
        from dockerpulse.cli.main import _parse_severities

        assert _parse_severities(None) is None
        assert _parse_severities("") is None

    def test_splits_comma_separated(self) -> None:
        from dockerpulse.cli.main import _parse_severities

        assert _parse_severities("critical,high") == ["critical", "high"]

    def test_strips_whitespace_and_lowercases(self) -> None:
        from dockerpulse.cli.main import _parse_severities

        assert _parse_severities(" Critical , HIGH ") == ["critical", "high"]

    def test_ignores_empty_segments(self) -> None:
        from dockerpulse.cli.main import _parse_severities

        result = _parse_severities("critical,,high,")
        assert result == ["critical", "high"]


# ---------------------------------------------------------------------------
# scan command
# ---------------------------------------------------------------------------


class TestScanCommand:
    """The scan command delegates to run_scan and renders a table."""

    def test_scan_no_vulns_shows_green_message(self) -> None:
        with (
            patch("dockerpulse.cli.main._config", return_value=_default_config()),
            patch("dockerpulse.cli.main._check_trivy"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=_scan()),
            patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
        ):
            result = runner.invoke(app, ["scan", "nginx:latest"])

        assert result.exit_code == 0
        assert "No vulnerabilities found" in result.output

    def test_scan_with_vulns_shows_table(self) -> None:
        scan_result = _scan_with_vulns()
        with (
            patch("dockerpulse.cli.main._config", return_value=_default_config()),
            patch("dockerpulse.cli.main._check_trivy"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=scan_result),
            patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
        ):
            result = runner.invoke(app, ["scan", "nginx:latest"])

        assert result.exit_code == 0
        assert "CVE-CRIT-1" in result.output
        assert "4 vulnerabilities" in result.output

    def test_scan_severity_filter_shows_count(self) -> None:
        scan_result = _scan_with_vulns()
        with (
            patch("dockerpulse.cli.main._config", return_value=_default_config()),
            patch("dockerpulse.cli.main._check_trivy"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=scan_result),
            patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
        ):
            result = runner.invoke(app, ["scan", "nginx:latest", "--severity", "critical"])

        assert result.exit_code == 0
        assert "1 of 4" in result.output

    def test_scan_severity_filter_no_match(self) -> None:
        # Only medium vulns, but filter for critical
        scan_result = _scan("img", [_vuln("CVE-1", "medium")])
        with (
            patch("dockerpulse.cli.main._config", return_value=_default_config()),
            patch("dockerpulse.cli.main._check_trivy"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=scan_result),
            patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
        ):
            result = runner.invoke(app, ["scan", "img", "--severity", "critical"])

        assert result.exit_code == 0
        assert "No CRITICAL vulnerabilities found" in result.output

    def test_scan_trivy_error_shows_message_and_exits(self) -> None:
        with (
            patch("dockerpulse.cli.main._config", return_value=_default_config()),
            patch("dockerpulse.cli.main._check_trivy"),
            patch(
                "dockerpulse.core.orchestrator.run_scan",
                side_effect=RuntimeError("Trivy failed"),
            ),
            patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
        ):
            result = runner.invoke(app, ["scan", "nginx:latest"])

        assert result.exit_code == 1
        assert "Trivy failed" in result.output

    def test_scan_uses_trivy_json_file_skips_trivy_check(self) -> None:
        """When --trivy-json is passed, _check_trivy() must NOT be called."""
        check_trivy = MagicMock()
        with (
            patch("dockerpulse.cli.main._config", return_value=_default_config()),
            patch("dockerpulse.cli.main._check_trivy", check_trivy),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=_scan()),
            patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
        ):
            runner.invoke(app, ["scan", "nginx:latest", "--trivy-json", "data.json"])

        check_trivy.assert_not_called()


# ---------------------------------------------------------------------------
# heal command
# ---------------------------------------------------------------------------


class TestHealCommand:
    """The heal command scans, filters, and streams LLM output."""

    def test_heal_no_vulns_exits_early(self) -> None:
        with (
            patch("dockerpulse.cli.main._config", return_value=_default_config()),
            patch("dockerpulse.cli.main._check_trivy"),
            patch("dockerpulse.cli.main._check_ollama"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=_scan()),
            patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
        ):
            result = runner.invoke(app, ["heal", "nginx:latest"])

        assert result.exit_code == 0
        assert "No vulnerabilities found" in result.output

    def test_heal_streams_output(self) -> None:
        scan_result = _scan_with_vulns()
        with (
            patch("dockerpulse.cli.main._config", return_value=_default_config()),
            patch("dockerpulse.cli.main._check_trivy"),
            patch("dockerpulse.cli.main._check_ollama"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=scan_result),
            patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
            patch("dockerpulse.core.factory.create_provider", return_value=MagicMock()),
            patch(
                "dockerpulse.core.orchestrator.run_heal_stream",
                return_value=iter(["Upgrade ", "base image."]),
            ),
        ):
            result = runner.invoke(app, ["heal", "nginx:latest"])

        assert result.exit_code == 0
        assert "Upgrade base image." in result.output

    def test_heal_shows_vulnerability_breakdown(self) -> None:
        scan_result = _scan_with_vulns()
        with (
            patch("dockerpulse.cli.main._config", return_value=_default_config()),
            patch("dockerpulse.cli.main._check_trivy"),
            patch("dockerpulse.cli.main._check_ollama"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=scan_result),
            patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
            patch("dockerpulse.core.factory.create_provider", return_value=MagicMock()),
            patch("dockerpulse.core.orchestrator.run_heal_stream", return_value=iter(["ok"])),
        ):
            result = runner.invoke(app, ["heal", "nginx:latest"])

        assert "Found 4 vulnerabilities" in result.output

    def test_heal_invalid_output_format_exits(self) -> None:
        with (
            patch("dockerpulse.cli.main._config", return_value=_default_config()),
            patch("dockerpulse.cli.main._check_trivy"),
            patch("dockerpulse.cli.main._check_ollama"),
        ):
            result = runner.invoke(app, ["heal", "nginx:latest", "--output", "invalid"])

        assert result.exit_code == 1
        assert "plan, dockerfile, commands" in result.output

    def test_heal_provider_error_shows_doctor_hint(self) -> None:
        scan_result = _scan_with_vulns()
        with (
            patch("dockerpulse.cli.main._config", return_value=_default_config()),
            patch("dockerpulse.cli.main._check_trivy"),
            patch("dockerpulse.cli.main._check_ollama"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=scan_result),
            patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
            patch("dockerpulse.core.factory.create_provider", return_value=MagicMock()),
            patch(
                "dockerpulse.core.orchestrator.run_heal_stream",
                side_effect=RuntimeError("Connection refused"),
            ),
        ):
            result = runner.invoke(app, ["heal", "nginx:latest"])

        assert result.exit_code == 1
        assert "Connection refused" in result.output
        assert "doctor" in result.output

    def test_heal_save_writes_file(self, tmp_path) -> None:
        out_file = tmp_path / "output.md"
        scan_result = _scan_with_vulns()
        with (
            patch("dockerpulse.cli.main._config", return_value=_default_config()),
            patch("dockerpulse.cli.main._check_trivy"),
            patch("dockerpulse.cli.main._check_ollama"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=scan_result),
            patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
            patch("dockerpulse.core.factory.create_provider", return_value=MagicMock()),
            patch(
                "dockerpulse.core.orchestrator.run_heal_stream",
                return_value=iter(["# Plan\n", "Upgrade."]),
            ),
        ):
            result = runner.invoke(app, ["heal", "nginx:latest", "--save", str(out_file)])

        assert result.exit_code == 0
        assert out_file.read_text() == "# Plan\nUpgrade."
        assert "Saved to" in result.output

    def test_heal_skips_ollama_check_when_external_provider(self) -> None:
        """When api_key is set, _check_ollama() must not be called."""
        cfg = _default_config()
        cfg.provider_api_key = "sk-test"
        cfg.provider_base_url = "https://api.groq.com/openai/v1"
        check_ollama = MagicMock()

        scan_result = _scan_with_vulns()
        with (
            patch("dockerpulse.cli.main._config", return_value=cfg),
            patch("dockerpulse.cli.main._check_trivy"),
            patch("dockerpulse.cli.main._check_ollama", check_ollama),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=scan_result),
            patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
            patch("dockerpulse.core.factory.create_provider", return_value=MagicMock()),
            patch("dockerpulse.core.orchestrator.run_heal_stream", return_value=iter(["ok"])),
        ):
            runner.invoke(app, ["heal", "nginx:latest"])

        check_ollama.assert_not_called()

    def test_heal_shows_filter_summary(self) -> None:
        scan_result = _scan_with_vulns()
        with (
            patch("dockerpulse.cli.main._config", return_value=_default_config()),
            patch("dockerpulse.cli.main._check_trivy"),
            patch("dockerpulse.cli.main._check_ollama"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=scan_result),
            patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
            patch("dockerpulse.core.factory.create_provider", return_value=MagicMock()),
            patch("dockerpulse.core.orchestrator.run_heal_stream", return_value=iter(["ok"])),
        ):
            result = runner.invoke(
                app, ["heal", "nginx:latest", "--severity", "critical,high", "--fix-only"]
            )

        assert result.exit_code == 0
        assert "Filters:" in result.output

    def test_heal_shows_vuln_cap_note(self) -> None:
        """When filtered vulns exceed vuln_cap, the CLI shows a cap note."""
        many_vulns = [_vuln(f"CVE-{i:04d}", "high", "1.0") for i in range(20)]
        scan_result = _scan("img", many_vulns)
        cfg = _default_config()
        cfg.vuln_cap = 5

        with (
            patch("dockerpulse.cli.main._config", return_value=cfg),
            patch("dockerpulse.cli.main._check_trivy"),
            patch("dockerpulse.cli.main._check_ollama"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=scan_result),
            patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
            patch("dockerpulse.core.factory.create_provider", return_value=MagicMock()),
            patch("dockerpulse.core.orchestrator.run_heal_stream", return_value=iter(["ok"])),
        ):
            result = runner.invoke(app, ["heal", "img"])

        assert "top 5 of 20" in result.output


# ---------------------------------------------------------------------------
# doctor command
# ---------------------------------------------------------------------------


class TestDoctorCommand:
    """The doctor command checks Trivy + AI provider and shows config."""

    def test_doctor_all_ok_local_ollama(self) -> None:
        cfg = _default_config()
        tags_response = MagicMock()
        tags_response.json.return_value = {"models": [{"name": "deepseek-coder:6.7b"}]}
        tags_response.raise_for_status = MagicMock()

        with (
            patch("dockerpulse.cli.main._config", return_value=cfg),
            patch("shutil.which", return_value="/usr/local/bin/trivy"),
            patch(
                "subprocess.run",
                return_value=MagicMock(returncode=0, stdout="Trivy (version 0.64.1)\n"),
            ),
            patch("httpx.get", return_value=tags_response),
        ):
            result = runner.invoke(app, ["doctor"])

        assert result.exit_code == 0
        assert "trivy" in result.output
        assert "ollama" in result.output
        assert "All dependencies OK" in result.output

    def test_doctor_external_provider(self) -> None:
        cfg = _default_config()
        cfg.provider_api_key = "gsk_test123456"
        cfg.provider_base_url = "https://api.groq.com/openai/v1"

        with (
            patch("dockerpulse.cli.main._config", return_value=cfg),
            patch("shutil.which", return_value="/usr/local/bin/trivy"),
            patch(
                "subprocess.run",
                return_value=MagicMock(returncode=0, stdout="Trivy (version 0.64.1)\n"),
            ),
        ):
            result = runner.invoke(app, ["doctor"])

        assert result.exit_code == 0
        assert "provider" in result.output
        assert "Groq" in result.output
        # Key should be masked
        assert "gsk_te" in result.output
        assert "gsk_test123456" not in result.output

    def test_doctor_no_trivy_no_docker_fails(self) -> None:
        cfg = _default_config()
        tags_response = MagicMock()
        tags_response.json.return_value = {"models": [{"name": "deepseek-coder:6.7b"}]}
        tags_response.raise_for_status = MagicMock()

        with (
            patch("dockerpulse.cli.main._config", return_value=cfg),
            patch("shutil.which", return_value=None),
            patch("httpx.get", return_value=tags_response),
        ):
            result = runner.invoke(app, ["doctor"])

        assert result.exit_code == 1
        assert "trivy" in result.output.lower()

    def test_doctor_shows_config_files(self) -> None:
        cfg = _default_config()
        cfg.loaded_files = ["/home/user/.config/dockerpulse/config.toml"]

        tags_response = MagicMock()
        tags_response.json.return_value = {"models": [{"name": "deepseek-coder:6.7b"}]}
        tags_response.raise_for_status = MagicMock()

        with (
            patch("dockerpulse.cli.main._config", return_value=cfg),
            patch("shutil.which", return_value="/usr/local/bin/trivy"),
            patch(
                "subprocess.run",
                return_value=MagicMock(returncode=0, stdout="Trivy (version 0.64.1)\n"),
            ),
            patch("httpx.get", return_value=tags_response),
        ):
            result = runner.invoke(app, ["doctor"])

        assert "/home/user/.config/dockerpulse/config.toml" in result.output

    def test_doctor_shows_active_defaults(self) -> None:
        cfg = _default_config()
        tags_response = MagicMock()
        tags_response.json.return_value = {"models": [{"name": "deepseek-coder:6.7b"}]}
        tags_response.raise_for_status = MagicMock()

        with (
            patch("dockerpulse.cli.main._config", return_value=cfg),
            patch("shutil.which", return_value="/usr/local/bin/trivy"),
            patch(
                "subprocess.run",
                return_value=MagicMock(returncode=0, stdout="Trivy (version 0.64.1)\n"),
            ),
            patch("httpx.get", return_value=tags_response),
        ):
            result = runner.invoke(app, ["doctor"])

        assert "model" in result.output
        assert "severity" in result.output
        assert "vuln_cap" in result.output
