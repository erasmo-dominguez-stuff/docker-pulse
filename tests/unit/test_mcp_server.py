"""
Tests for MCP server tools: scan_image, heal_image, get_image_history.

Each tool is a thin delegation layer tested for correct wiring.
"""

from unittest.mock import MagicMock, patch

from src.schema.vulnerability import ScanResult


def _empty_scan(target: str = "nginx:latest") -> ScanResult:
    return ScanResult(target=target, scanner="trivy", vulnerabilities=[])


class TestMcpTools:
    """Each MCP tool delegates correctly to adapters and orchestrator."""

    def test_scan_image_returns_dict(self) -> None:
        from src.mcp.server import scan_image

        expected = _empty_scan()

        with (
            patch("src.mcp.server.create_scanner", return_value=MagicMock()),
            patch("src.mcp.server.run_scan", return_value=expected),
        ):
            assert scan_image("nginx:latest") == expected.model_dump()

    def test_heal_image_returns_response(self) -> None:
        from src.mcp.server import heal_image

        with (
            patch("src.mcp.server.create_scanner", return_value=MagicMock()),
            patch("src.mcp.server.run_scan", return_value=_empty_scan()),
            patch("src.mcp.server.create_provider", return_value=MagicMock()),
            patch("src.mcp.server.run_heal", return_value="Upgrade base image."),
        ):
            assert heal_image("nginx:latest") == "Upgrade base image."

    def test_get_image_history_delegates_to_adapter(self) -> None:
        from src.mcp.server import get_image_history

        mock_adapter = MagicMock()
        mock_adapter.get_history.return_value = "IMAGE LAYER HISTORY"

        with patch("src.mcp.server.DockerHistoryAdapter", return_value=mock_adapter):
            result = get_image_history("nginx:latest")

        mock_adapter.get_history.assert_called_once_with("nginx:latest")
        assert result == "IMAGE LAYER HISTORY"
