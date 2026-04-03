"""
Spec: src/core/orchestrator.py

  run_scan(target)
    - calls run_trivy_scan with the given target
    - passes the raw trivy output to parse_trivy_json
    - returns the ScanResult produced by parse_trivy_json

  run_heal(scan_result, provider)
    - calls provider.complete with the loaded system prompt and a user prompt
    - user prompt contains the image name
    - user prompt contains CVE details from scan_result
    - returns the provider's response string
    - returns a clean message when there are no vulnerabilities
    - sends only the top 20 vulnerabilities when more than 20 are present

  run_heal_stream(scan_result, provider)
    - calls provider.stream_complete and yields each chunk
    - yields a clean message when there are no vulnerabilities
    - stops after streaming all chunks from the provider
"""

import json
from unittest.mock import MagicMock, patch

from src.schema.vulnerability import ScanResult, Vulnerability

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_EMPTY_TRIVY_JSON = json.dumps({"Results": []})


def _make_vuln(cve_id: str = "CVE-2024-0001", severity: str = "high") -> Vulnerability:
    return Vulnerability(
        id=cve_id,
        package="openssl",
        current_version="1.1.1",
        fixed_in="1.1.2",
        severity=severity,
        description="Test vulnerability",
    )


def _make_scan(
    target: str = "nginx:latest",
    vuln_count: int = 1,
) -> ScanResult:
    return ScanResult(
        target=target,
        scanner="trivy",
        vulnerabilities=[
            _make_vuln(f"CVE-2024-{i:04d}") for i in range(vuln_count)
        ],
    )


def _make_empty_scan(target: str = "scratch:latest") -> ScanResult:
    return ScanResult(target=target, scanner="trivy", vulnerabilities=[])


# ---------------------------------------------------------------------------
# run_scan
# ---------------------------------------------------------------------------


class TestRunScan:
    """run_scan orchestrates Trivy invocation and JSON parsing."""

    def test_calls_run_trivy_scan_with_target(self) -> None:
        from src.core.orchestrator import run_scan

        with (
            patch(
                "src.core.orchestrator.run_trivy_scan", return_value=_EMPTY_TRIVY_JSON
            ) as mock_trivy,
            patch(
                "src.core.orchestrator.parse_trivy_json",
                return_value=_make_empty_scan(),
            ),
        ):
            run_scan("nginx:latest")

        mock_trivy.assert_called_once_with("nginx:latest")

    def test_passes_raw_output_to_parser(self) -> None:
        from src.core.orchestrator import run_scan

        raw = '{"Results": [{"Target": "nginx:latest", "Vulnerabilities": null}]}'
        with (
            patch("src.core.orchestrator.run_trivy_scan", return_value=raw),
            patch(
                "src.core.orchestrator.parse_trivy_json",
                return_value=_make_empty_scan(),
            ) as mock_parse,
        ):
            run_scan("nginx:latest")

        mock_parse.assert_called_once_with(raw, "nginx:latest")

    def test_returns_scan_result_from_parser(self) -> None:
        from src.core.orchestrator import run_scan

        expected = _make_scan("nginx:latest", vuln_count=3)
        with (
            patch("src.core.orchestrator.run_trivy_scan", return_value=_EMPTY_TRIVY_JSON),
            patch("src.core.orchestrator.parse_trivy_json", return_value=expected),
        ):
            result = run_scan("nginx:latest")

        assert result is expected


# ---------------------------------------------------------------------------
# run_heal
# ---------------------------------------------------------------------------


class TestRunHeal:
    """run_heal generates a blocking remediation plan via the LLM provider."""

    def test_calls_provider_complete_with_prompts(self) -> None:
        from src.core.orchestrator import run_heal

        scan = _make_scan()
        provider = MagicMock()
        provider.complete.return_value = "Update base image."

        with patch("src.core.orchestrator.load_prompt", return_value="[system]"):
            run_heal(scan, provider)

        provider.complete.assert_called_once()

    def test_passes_system_prompt_as_first_arg(self) -> None:
        from src.core.orchestrator import run_heal

        scan = _make_scan()
        provider = MagicMock()
        provider.complete.return_value = "plan"

        with patch("src.core.orchestrator.load_prompt", return_value="SYSTEM_CONTENT"):
            run_heal(scan, provider)

        system_arg = provider.complete.call_args[0][0]
        assert system_arg == "SYSTEM_CONTENT"

    def test_user_prompt_includes_image_name(self) -> None:
        from src.core.orchestrator import run_heal

        scan = _make_scan(target="my-app:v1.2")
        provider = MagicMock()
        provider.complete.return_value = "plan"

        with patch("src.core.orchestrator.load_prompt", return_value="sys"):
            run_heal(scan, provider)

        user_arg = provider.complete.call_args[0][1]
        assert "my-app:v1.2" in user_arg

    def test_user_prompt_includes_cve_id(self) -> None:
        from src.core.orchestrator import run_heal

        scan = _make_scan()
        provider = MagicMock()
        provider.complete.return_value = "plan"

        with patch("src.core.orchestrator.load_prompt", return_value="sys"):
            run_heal(scan, provider)

        user_arg = provider.complete.call_args[0][1]
        assert "CVE-2024-0000" in user_arg

    def test_returns_provider_response(self) -> None:
        from src.core.orchestrator import run_heal

        scan = _make_scan()
        provider = MagicMock()
        provider.complete.return_value = "Upgrade to python:3.12-slim."

        with patch("src.core.orchestrator.load_prompt", return_value="sys"):
            result = run_heal(scan, provider)

        assert result == "Upgrade to python:3.12-slim."

    def test_returns_clean_message_when_no_vulnerabilities(self) -> None:
        from src.core.orchestrator import run_heal

        provider = MagicMock()

        with patch("src.core.orchestrator.load_prompt", return_value="sys"):
            result = run_heal(_make_empty_scan(), provider)

        provider.complete.assert_not_called()
        assert "No vulnerabilities" in result

    def test_truncates_to_top_20_vulnerabilities(self) -> None:
        from src.core.orchestrator import run_heal

        scan = _make_scan(vuln_count=25)
        provider = MagicMock()
        provider.complete.return_value = "plan"

        with patch("src.core.orchestrator.load_prompt", return_value="sys"):
            run_heal(scan, provider)

        user_arg = provider.complete.call_args[0][1]
        # Only CVE-2024-0000 through CVE-2024-0019 (top 20) should appear
        assert "CVE-2024-0019" in user_arg
        assert "CVE-2024-0020" not in user_arg

    def test_loads_heal_system_prompt_by_name(self) -> None:
        from src.core.orchestrator import run_heal

        scan = _make_scan()
        provider = MagicMock()
        provider.complete.return_value = "plan"

        with patch("src.core.orchestrator.load_prompt", return_value="sys") as mock_load:
            run_heal(scan, provider)

        mock_load.assert_called_with("heal_system")


# ---------------------------------------------------------------------------
# run_heal_stream
# ---------------------------------------------------------------------------


class TestRunHealStream:
    """run_heal_stream delegates to provider.stream_complete and yields chunks."""

    def test_yields_chunks_from_provider(self) -> None:
        from src.core.orchestrator import run_heal_stream

        scan = _make_scan()
        provider = MagicMock()
        provider.stream_complete.return_value = iter(["Hello", " world", "!"])

        with patch("src.core.orchestrator.load_prompt", return_value="sys"):
            chunks = list(run_heal_stream(scan, provider))

        assert chunks == ["Hello", " world", "!"]

    def test_calls_stream_complete_not_complete(self) -> None:
        from src.core.orchestrator import run_heal_stream

        scan = _make_scan()
        provider = MagicMock()
        provider.stream_complete.return_value = iter(["token"])

        with patch("src.core.orchestrator.load_prompt", return_value="sys"):
            list(run_heal_stream(scan, provider))

        provider.stream_complete.assert_called_once()
        provider.complete.assert_not_called()

    def test_yields_clean_message_when_no_vulnerabilities(self) -> None:
        from src.core.orchestrator import run_heal_stream

        provider = MagicMock()

        with patch("src.core.orchestrator.load_prompt", return_value="sys"):
            chunks = list(run_heal_stream(_make_empty_scan(), provider))

        provider.stream_complete.assert_not_called()
        assert any("No vulnerabilities" in c for c in chunks)

    def test_result_is_an_iterator(self) -> None:
        from src.core.orchestrator import run_heal_stream

        scan = _make_scan()
        provider = MagicMock()
        provider.stream_complete.return_value = iter(["chunk"])

        with patch("src.core.orchestrator.load_prompt", return_value="sys"):
            result = run_heal_stream(scan, provider)

        assert hasattr(result, "__iter__")
        assert hasattr(result, "__next__")

    def test_passes_system_prompt_to_stream_complete(self) -> None:
        from src.core.orchestrator import run_heal_stream

        scan = _make_scan()
        provider = MagicMock()
        provider.stream_complete.return_value = iter(["x"])

        with patch("src.core.orchestrator.load_prompt", return_value="MY_SYSTEM"):
            list(run_heal_stream(scan, provider))

        system_arg = provider.stream_complete.call_args[0][0]
        assert system_arg == "MY_SYSTEM"
