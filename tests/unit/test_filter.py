"""
Spec: src/utils/filter.py

  filter_vulnerabilities(vulnerabilities, severities=None, fix_only=False)
    - returns the full list unchanged when no filters are applied
    - filters by a single severity (case-insensitive)
    - filters by multiple severities
    - severity comparison is case-insensitive
    - fix_only=True removes entries where fixed_in is None
    - fix_only=True keeps entries where fixed_in is set
    - both filters can be combined
    - returns an empty list when nothing matches
    - never modifies the original list
    - returns a new list object (not the same reference)
"""

from src.schema.vulnerability import Vulnerability

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _vuln(
    cve_id: str = "CVE-2024-0001",
    severity: str = "high",
    fixed_in: str | None = "1.0.1",
) -> Vulnerability:
    return Vulnerability(
        id=cve_id,
        package="libfoo",
        current_version="1.0.0",
        fixed_in=fixed_in,
        severity=severity,
        description="test",
    )


# ---------------------------------------------------------------------------
# No filters
# ---------------------------------------------------------------------------


class TestNoFilter:
    """With default arguments the function is a no-op."""

    def test_returns_all_when_no_filter(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", "high"), _vuln("CVE-2", "critical")]
        assert filter_vulnerabilities(vulns) == vulns

    def test_returns_new_list_not_same_reference(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        vulns = [_vuln()]
        result = filter_vulnerabilities(vulns)
        assert result is not vulns

    def test_empty_input_returns_empty(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        assert filter_vulnerabilities([]) == []


# ---------------------------------------------------------------------------
# Severity filter
# ---------------------------------------------------------------------------


class TestSeverityFilter:
    """Severity filtering keeps only matching rows."""

    def test_single_severity_keeps_matching(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", "critical"), _vuln("CVE-2", "high"), _vuln("CVE-3", "low")]
        result = filter_vulnerabilities(vulns, severities=["critical"])
        assert len(result) == 1
        assert result[0].id == "CVE-1"

    def test_multiple_severities_keep_all_matching(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", "critical"), _vuln("CVE-2", "high"), _vuln("CVE-3", "low")]
        result = filter_vulnerabilities(vulns, severities=["critical", "high"])
        assert {v.id for v in result} == {"CVE-1", "CVE-2"}

    def test_severity_filter_is_case_insensitive_input(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", "critical")]
        result = filter_vulnerabilities(vulns, severities=["CRITICAL"])
        assert len(result) == 1

    def test_severity_filter_is_case_insensitive_data(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        vuln = Vulnerability(
            id="CVE-X",
            package="pkg",
            current_version="1.0",
            fixed_in=None,
            severity="HIGH",  # stored in uppercase
            description="desc",
        )
        result = filter_vulnerabilities([vuln], severities=["high"])
        assert len(result) == 1

    def test_no_match_returns_empty(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", "medium")]
        result = filter_vulnerabilities(vulns, severities=["critical"])
        assert result == []

    def test_none_severities_skips_filter(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", "critical"), _vuln("CVE-2", "low")]
        result = filter_vulnerabilities(vulns, severities=None)
        assert len(result) == 2


# ---------------------------------------------------------------------------
# Fix-only filter
# ---------------------------------------------------------------------------


class TestFixOnlyFilter:
    """fix_only=True removes vulnerabilities without a known fix."""

    def test_removes_entries_with_no_fix(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", fixed_in="1.0.1"), _vuln("CVE-2", fixed_in=None)]
        result = filter_vulnerabilities(vulns, fix_only=True)
        assert len(result) == 1
        assert result[0].id == "CVE-1"

    def test_keeps_entries_with_a_fix(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", fixed_in="2.0")]
        result = filter_vulnerabilities(vulns, fix_only=True)
        assert result[0].fixed_in == "2.0"

    def test_false_by_default_keeps_unfixed(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", fixed_in=None)]
        result = filter_vulnerabilities(vulns)
        assert len(result) == 1

    def test_all_unfixed_returns_empty(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        vulns = [_vuln(fixed_in=None), _vuln(fixed_in=None)]
        result = filter_vulnerabilities(vulns, fix_only=True)
        assert result == []


# ---------------------------------------------------------------------------
# Combined filters
# ---------------------------------------------------------------------------


class TestCombinedFilters:
    """Severity and fix_only can be combined."""

    def test_severity_and_fix_only_both_applied(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        vulns = [
            _vuln("CVE-1", "critical", fixed_in="1.1"),   # passes both
            _vuln("CVE-2", "critical", fixed_in=None),    # fails fix_only
            _vuln("CVE-3", "high",     fixed_in="2.0"),   # fails severity
            _vuln("CVE-4", "high",     fixed_in=None),    # fails both
        ]
        result = filter_vulnerabilities(vulns, severities=["critical"], fix_only=True)
        assert [v.id for v in result] == ["CVE-1"]

    def test_combined_returns_empty_when_nothing_matches(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        vulns = [_vuln("CVE-1", "medium", fixed_in=None)]
        result = filter_vulnerabilities(vulns, severities=["critical"], fix_only=True)
        assert result == []

    def test_original_list_is_not_mutated(self) -> None:
        from src.utils.filter import filter_vulnerabilities

        original = [_vuln("CVE-1", "critical"), _vuln("CVE-2", "low")]
        original_len = len(original)
        filter_vulnerabilities(original, severities=["critical"], fix_only=True)
        assert len(original) == original_len
