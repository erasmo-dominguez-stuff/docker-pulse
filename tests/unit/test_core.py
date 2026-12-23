"""
Tests for core business logic: orchestrator, filter, factory.

These are the pure functions that don't touch external systems.
"""

from unittest.mock import MagicMock, patch

from dockerpulse.models import ScanResult, Vulnerability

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


def _scan(target: str = "nginx:latest", vuln_count: int = 1) -> ScanResult:
    return ScanResult(
        target=target,
        scanner="trivy",
        vulnerabilities=[_vuln(f"CVE-2024-{i:04d}") for i in range(vuln_count)],
    )


def _empty_scan(target: str = "scratch:latest") -> ScanResult:
    return ScanResult(target=target, scanner="trivy", vulnerabilities=[])


def _mixed_scan() -> ScanResult:
    """Scan with mixed severities and fix availability."""
    return ScanResult(
        target="testimage:latest",
        scanner="trivy",
        vulnerabilities=[
            _vuln("CVE-CRIT-FIX", "critical", "1.1"),
            _vuln("CVE-HIGH-FIX", "high", "2.1"),
            _vuln("CVE-LOW-NOFIX", "low", None),
        ],
    )


# ===========================================================================
# run_scan
# ===========================================================================


class TestRunScan:
    """run_scan delegates to the Scanner adapter."""

    def test_delegates_to_scanner_and_returns_result(self) -> None:
        from dockerpulse.core.orchestrator import run_scan

        expected = _scan("nginx:latest", vuln_count=3)
        mock_scanner = MagicMock()
        mock_scanner.scan.return_value = expected

        result = run_scan(mock_scanner, "nginx:latest")

        mock_scanner.scan.assert_called_once_with("nginx:latest")
        assert result is expected


# ===========================================================================
# run_heal
# ===========================================================================


class TestRunHeal:
    """run_heal generates a remediation plan via the LLM provider."""

    def test_returns_provider_response(self) -> None:
        from dockerpulse.core.orchestrator import run_heal

        provider = MagicMock()
        provider.complete.return_value = "Upgrade to python:3.12-slim."

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
            result = run_heal(_scan(), provider)

        # Sections 1-2 come from the scan; the model's answer follows them.
        assert result.startswith("## 1 · Risk Summary")
        assert result.endswith("Upgrade to python:3.12-slim.")

    def test_user_prompt_includes_image_and_cve(self) -> None:
        from dockerpulse.core.orchestrator import run_heal

        provider = MagicMock()
        provider.complete.return_value = "plan"

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
            run_heal(_scan(target="my-app:v1.2"), provider)

        user_arg = provider.complete.call_args[0][1]
        assert "my-app:v1.2" in user_arg
        assert "CVE-2024-0000" in user_arg

    def test_loads_heal_system_prompt(self) -> None:
        from dockerpulse.core.orchestrator import run_heal

        provider = MagicMock()
        provider.complete.return_value = "plan"

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys") as mock_load:
            run_heal(_scan(), provider)

        mock_load.assert_called_with("heal_system")

    def test_no_vulns_returns_clean_message(self) -> None:
        from dockerpulse.core.orchestrator import run_heal

        provider = MagicMock()

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
            result = run_heal(_empty_scan(), provider)

        provider.complete.assert_not_called()
        assert "No vulnerabilities" in result

    def test_truncates_to_top_10(self) -> None:
        from dockerpulse.core.orchestrator import run_heal

        provider = MagicMock()
        provider.complete.return_value = "plan"

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
            run_heal(_scan(vuln_count=25), provider)

        user_arg = provider.complete.call_args[0][1]
        assert "CVE-2024-0009" in user_arg
        assert "CVE-2024-0010" not in user_arg

    def test_digest_included_in_prompt_when_present(self) -> None:
        from dockerpulse.core.orchestrator import run_heal

        provider = MagicMock()
        provider.complete.return_value = "plan"
        scan = _scan()
        scan = scan.model_copy(update={"digest": "python@sha256:deadbeef"})

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
            run_heal(scan, provider)

        user_arg = provider.complete.call_args[0][1]
        assert "python@sha256:deadbeef" in user_arg

    def test_digest_absent_from_prompt_when_none(self) -> None:
        from dockerpulse.core.orchestrator import run_heal

        provider = MagicMock()
        provider.complete.return_value = "plan"

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
            run_heal(_scan(), provider)  # digest=None by default

        user_arg = provider.complete.call_args[0][1]
        assert "sha256" not in user_arg
        assert "Pinned reference" not in user_arg


# ===========================================================================
# run_heal filtering
# ===========================================================================


class TestRunHealFiltering:
    """run_heal respects severity, fix_only, and output_format."""

    def test_severity_filter(self) -> None:
        from dockerpulse.core.orchestrator import run_heal

        provider = MagicMock()
        provider.complete.return_value = "plan"

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
            run_heal(_mixed_scan(), provider, severities=["critical"])

        user_arg = provider.complete.call_args[0][1]
        assert "CVE-CRIT-FIX" in user_arg
        assert "CVE-HIGH-FIX" not in user_arg

    def test_fix_only_filter(self) -> None:
        from dockerpulse.core.orchestrator import run_heal

        provider = MagicMock()
        provider.complete.return_value = "plan"

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
            run_heal(_mixed_scan(), provider, fix_only=True)

        user_arg = provider.complete.call_args[0][1]
        assert "CVE-LOW-NOFIX" not in user_arg

    def test_filter_eliminates_all_returns_no_vulns(self) -> None:
        from dockerpulse.core.orchestrator import run_heal

        provider = MagicMock()

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
            result = run_heal(_mixed_scan(), provider, severities=["unknown"])

        provider.complete.assert_not_called()
        assert "No vulnerabilities" in result

    def test_output_format_dockerfile(self) -> None:
        from dockerpulse.core.orchestrator import run_heal

        provider = MagicMock()
        provider.complete.return_value = "FROM nginx"

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys") as mock_load:
            run_heal(_scan(), provider, output_format="dockerfile")

        mock_load.assert_called_with("heal_dockerfile")

    def test_output_format_commands(self) -> None:
        from dockerpulse.core.orchestrator import run_heal

        provider = MagicMock()
        provider.complete.return_value = "apt-get install"

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys") as mock_load:
            run_heal(_scan(), provider, output_format="commands")

        mock_load.assert_called_with("heal_commands")

    def test_unknown_format_falls_back_to_heal_system(self) -> None:
        from dockerpulse.core.orchestrator import run_heal

        provider = MagicMock()
        provider.complete.return_value = "fallback"

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys") as mock_load:
            run_heal(_scan(), provider, output_format="invalid_format")

        mock_load.assert_called_with("heal_system")


# ===========================================================================
# run_heal_stream
# ===========================================================================


class TestRunHealStream:
    """run_heal_stream yields remediation chunks from the LLM provider."""

    def test_yields_chunks(self) -> None:
        from dockerpulse.core.orchestrator import run_heal_stream

        provider = MagicMock()
        provider.stream_complete.return_value = iter(["Hello", " world", "!"])

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
            chunks = list(run_heal_stream(_scan(), provider))

        # The plan opens with the scan-derived sections, then the model's tokens.
        assert chunks[0].startswith("## 1 · Risk Summary")
        assert chunks[1:] == ["Hello", " world", "!"]

    def test_no_vulns_yields_clean_message(self) -> None:
        from dockerpulse.core.orchestrator import run_heal_stream

        provider = MagicMock()

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
            chunks = list(run_heal_stream(_empty_scan(), provider))

        provider.stream_complete.assert_not_called()
        assert any("No vulnerabilities" in c for c in chunks)

    def test_severity_filter_applied(self) -> None:
        from dockerpulse.core.orchestrator import run_heal_stream

        provider = MagicMock()
        provider.stream_complete.return_value = iter(["token"])

        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
            list(run_heal_stream(_mixed_scan(), provider, severities=["critical"]))

        user_arg = provider.stream_complete.call_args[0][1]
        assert "CVE-CRIT-FIX" in user_arg
        assert "CVE-HIGH-FIX" not in user_arg


# ===========================================================================
# filter_vulnerabilities
# ===========================================================================


class TestFilterVulnerabilities:
    """filter_vulnerabilities applies severity and fix_only filters."""

    def test_no_filter_returns_all(self) -> None:
        from dockerpulse.core.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", "high"), _vuln("CVE-2", "critical")]
        assert filter_vulnerabilities(vulns) == vulns

    def test_empty_input(self) -> None:
        from dockerpulse.core.filter import filter_vulnerabilities

        assert filter_vulnerabilities([]) == []

    def test_single_severity(self) -> None:
        from dockerpulse.core.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", "critical"), _vuln("CVE-2", "high"), _vuln("CVE-3", "low")]
        result = filter_vulnerabilities(vulns, severities=["critical"])
        assert [v.id for v in result] == ["CVE-1"]

    def test_multiple_severities(self) -> None:
        from dockerpulse.core.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", "critical"), _vuln("CVE-2", "high"), _vuln("CVE-3", "low")]
        result = filter_vulnerabilities(vulns, severities=["critical", "high"])
        assert {v.id for v in result} == {"CVE-1", "CVE-2"}

    def test_severity_is_case_insensitive(self) -> None:
        from dockerpulse.core.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", "critical")]
        assert len(filter_vulnerabilities(vulns, severities=["CRITICAL"])) == 1

    def test_fix_only_removes_unfixed(self) -> None:
        from dockerpulse.core.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", fixed_in="1.0.1"), _vuln("CVE-2", fixed_in=None)]
        result = filter_vulnerabilities(vulns, fix_only=True)
        assert [v.id for v in result] == ["CVE-1"]

    def test_combined_severity_and_fix_only(self) -> None:
        from dockerpulse.core.filter import filter_vulnerabilities

        vulns = [
            _vuln("CVE-1", "critical", "1.1"),  # passes both
            _vuln("CVE-2", "critical", None),  # fails fix_only
            _vuln("CVE-3", "high", "2.0"),  # fails severity
        ]
        result = filter_vulnerabilities(vulns, severities=["critical"], fix_only=True)
        assert [v.id for v in result] == ["CVE-1"]


# ===========================================================================
# Factory
# ===========================================================================


class TestFactory:
    """create_scanner and create_provider return the right adapters."""

    def test_create_scanner_default_is_trivy(self) -> None:
        from dockerpulse.adapters.trivy import TrivyScanner
        from dockerpulse.core.factory import create_scanner

        assert isinstance(create_scanner(), TrivyScanner)

    def test_create_scanner_with_file(self) -> None:
        from dockerpulse.adapters.trivy import JsonFileScanner
        from dockerpulse.core.factory import create_scanner

        assert isinstance(create_scanner("/tmp/trivy.json"), JsonFileScanner)

    def test_create_provider(self) -> None:
        with patch("dockerpulse.core.factory.OllamaProvider") as mock_cls:
            from dockerpulse.core.factory import create_provider

            create_provider("llama3:latest")

        mock_cls.assert_called_once_with(model="llama3:latest", base_url=None, temperature=None)
