"""
Tests for MCP server tools: scan_image, heal_image, get_image_history.

Each tool is a thin delegation layer tested for correct wiring,
parameter forwarding, and error propagation.
"""

from unittest.mock import MagicMock, patch

from dockerpulse.models import ScanResult, Vulnerability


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


def _empty_scan(target: str = "nginx:latest") -> ScanResult:
    return ScanResult(target=target, scanner="trivy", vulnerabilities=[])


def _scan_with_vulns(target: str = "nginx:latest") -> ScanResult:
    return ScanResult(
        target=target,
        scanner="trivy",
        vulnerabilities=[
            _vuln("CVE-CRIT-1", "critical", "2.0"),
            _vuln("CVE-HIGH-1", "high", "1.2"),
        ],
    )


def _mock_config():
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


class TestScanImage:
    """scan_image delegates to run_scan and returns a dict."""

    def test_returns_scan_result_dict(self) -> None:
        from dockerpulse.mcp.server import scan_image

        expected = _empty_scan()

        with (
            patch("dockerpulse.core.factory.TrivyScanner"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=expected),
        ):
            result = scan_image("nginx:latest")

        assert result == expected.model_dump()

    def test_returns_vulnerabilities_in_dict(self) -> None:
        from dockerpulse.mcp.server import scan_image

        expected = _scan_with_vulns()

        with (
            patch("dockerpulse.core.factory.TrivyScanner"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=expected),
        ):
            result = scan_image("nginx:latest")

        assert len(result["vulnerabilities"]) == 2
        assert result["vulnerabilities"][0]["id"] == "CVE-CRIT-1"

    def test_propagates_scanner_error(self) -> None:
        import pytest

        from dockerpulse.mcp.server import scan_image

        with (
            patch("dockerpulse.core.factory.TrivyScanner"),
            patch(
                "dockerpulse.core.orchestrator.run_scan",
                side_effect=RuntimeError("Trivy crashed"),
            ),
        ):
            with pytest.raises(RuntimeError, match="Trivy crashed"):
                scan_image("nginx:latest")


class TestHealImage:
    """heal_image forwards parameters to run_heal."""

    def test_returns_heal_response(self) -> None:
        from dockerpulse.mcp.server import heal_image

        with (
            patch("dockerpulse.config.load_config", return_value=_mock_config()),
            patch("dockerpulse.core.factory.TrivyScanner"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=_empty_scan()),
            patch("dockerpulse.core.factory.OllamaProvider"),
            patch("dockerpulse.core.orchestrator.run_heal", return_value="Upgrade base image."),
        ):
            assert heal_image("nginx:latest") == "Upgrade base image."

    def test_forwards_severity_parameter(self) -> None:
        from dockerpulse.mcp.server import heal_image

        run_heal = MagicMock(return_value="Plan")
        with (
            patch("dockerpulse.config.load_config", return_value=_mock_config()),
            patch("dockerpulse.core.factory.TrivyScanner"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=_scan_with_vulns()),
            patch("dockerpulse.core.factory.OllamaProvider"),
            patch("dockerpulse.core.orchestrator.run_heal", run_heal),
        ):
            heal_image("nginx:latest", severity="critical,high")

        _, kwargs = run_heal.call_args
        assert kwargs["severities"] == ["critical", "high"]

    def test_forwards_output_format(self) -> None:
        from dockerpulse.mcp.server import heal_image

        run_heal = MagicMock(return_value="FROM nginx:latest")
        with (
            patch("dockerpulse.config.load_config", return_value=_mock_config()),
            patch("dockerpulse.core.factory.TrivyScanner"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=_scan_with_vulns()),
            patch("dockerpulse.core.factory.OllamaProvider"),
            patch("dockerpulse.core.orchestrator.run_heal", run_heal),
        ):
            heal_image("nginx:latest", output_format="dockerfile")

        _, kwargs = run_heal.call_args
        assert kwargs["output_format"] == "dockerfile"

    def test_forwards_fix_only(self) -> None:
        from dockerpulse.mcp.server import heal_image

        run_heal = MagicMock(return_value="Plan")
        with (
            patch("dockerpulse.config.load_config", return_value=_mock_config()),
            patch("dockerpulse.core.factory.TrivyScanner"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=_scan_with_vulns()),
            patch("dockerpulse.core.factory.OllamaProvider"),
            patch("dockerpulse.core.orchestrator.run_heal", run_heal),
        ):
            heal_image("nginx:latest", fix_only=True)

        _, kwargs = run_heal.call_args
        assert kwargs["fix_only"] is True

    def test_propagates_provider_error(self) -> None:
        import pytest

        from dockerpulse.mcp.server import heal_image

        with (
            patch("dockerpulse.config.load_config", return_value=_mock_config()),
            patch("dockerpulse.core.factory.TrivyScanner"),
            patch("dockerpulse.core.orchestrator.run_scan", return_value=_scan_with_vulns()),
            patch("dockerpulse.core.factory.OllamaProvider"),
            patch(
                "dockerpulse.core.orchestrator.run_heal",
                side_effect=RuntimeError("LLM connection refused"),
            ),
        ):
            with pytest.raises(RuntimeError, match="LLM connection refused"):
                heal_image("nginx:latest")


class TestGetImageHistory:
    """get_image_history delegates to DockerHistoryAdapter."""

    def test_returns_history_output(self) -> None:
        from dockerpulse.mcp.server import get_image_history

        mock_adapter = MagicMock()
        mock_adapter.get_history.return_value = "IMAGE LAYER HISTORY"

        with patch(
            "dockerpulse.adapters.docker.DockerHistoryAdapter",
            return_value=mock_adapter,
        ):
            result = get_image_history("nginx:latest")

        mock_adapter.get_history.assert_called_once_with("nginx:latest")
        assert result == "IMAGE LAYER HISTORY"

    def test_propagates_docker_error(self) -> None:
        import pytest

        from dockerpulse.mcp.server import get_image_history

        mock_adapter = MagicMock()
        mock_adapter.get_history.side_effect = RuntimeError("docker not found")

        with patch(
            "dockerpulse.adapters.docker.DockerHistoryAdapter",
            return_value=mock_adapter,
        ):
            with pytest.raises(RuntimeError, match="docker not found"):
                get_image_history("nginx:latest")
