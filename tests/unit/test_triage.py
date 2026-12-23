"""
Tests for the deterministic parts of `heal`: package-manager detection, the
scan-derived plan sections, Trivy OS/type parsing and the OS context in the prompt.
"""

import json
from unittest.mock import MagicMock, patch

import pytest

from dockerpulse.core.triage import (
    COMPILED,
    action_for,
    base_os_label,
    describe_user,
    os_package_manager,
    package_manager,
    render_patch_table,
    render_plan_header,
    render_risk_summary,
)
from dockerpulse.models import ScanResult, Vulnerability

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _vuln(
    cve_id: str = "CVE-2026-0001",
    package: str = "busybox",
    severity: str = "high",
    fixed_in: str | None = "1.37.0-r34",
    pkg_type: str | None = "alpine",
    installed: str = "1.37.0-r30",
) -> Vulnerability:
    return Vulnerability(
        id=cve_id,
        package=package,
        current_version=installed,
        fixed_in=fixed_in,
        severity=severity,
        description="",
        pkg_type=pkg_type,
    )


def _scan(vulns: list[Vulnerability], **kwargs) -> ScanResult:
    return ScanResult(target="grafana/k6:1.8.3", scanner="trivy", vulnerabilities=vulns, **kwargs)


# ===========================================================================
# package_manager / action_for / base OS
# ===========================================================================


class TestPackageManager:
    @pytest.mark.parametrize(
        ("pkg_type", "expected"),
        [
            ("alpine", "apk"),
            ("debian", "apt-get"),
            ("Ubuntu", "apt-get"),
            ("rocky", "dnf"),
            ("python-pkg", "pip"),
            ("npm", "npm"),
            ("jar", "maven"),
            ("gobinary", COMPILED),
            ("rust-binary", COMPILED),
            ("something-new", None),
            ("", None),
            (None, None),
        ],
    )
    def test_mapping(self, pkg_type: str | None, expected: str | None) -> None:
        assert package_manager(pkg_type) == expected

    def test_os_package_manager(self) -> None:
        assert os_package_manager("alpine") == "apk"
        assert os_package_manager("Debian") == "apt-get"
        assert os_package_manager("plan9") is None
        assert os_package_manager(None) is None

    def test_base_os_label(self) -> None:
        assert base_os_label("alpine", "3.22.1") == "alpine 3.22.1"
        assert base_os_label("alpine", None) == "alpine"
        assert base_os_label(None, "3.22.1") is None


class TestActionFor:
    def test_no_fix(self) -> None:
        assert action_for(_vuln(fixed_in=None)) == "no fix available"

    def test_os_package(self) -> None:
        assert action_for(_vuln(pkg_type="alpine")) == "upgrade via apk"

    def test_compiled_in_component_needs_new_release(self) -> None:
        assert action_for(_vuln(pkg_type="gobinary")) == "rebuild with a patched release"

    def test_unknown_type(self) -> None:
        assert action_for(_vuln(pkg_type=None)) == "upgrade"


# ===========================================================================
# render_risk_summary
# ===========================================================================


class TestRiskSummary:
    def _mixed(self) -> ScanResult:
        return _scan(
            [
                _vuln("CVE-A", severity="high"),
                _vuln("CVE-B", severity="high", fixed_in=None),
                _vuln("CVE-C", severity="medium"),
            ],
            os_family="alpine",
            os_name="3.22.1",
        )

    def test_counts_come_from_the_scan(self) -> None:
        scan = self._mixed()
        text = render_risk_summary(scan, scan.vulnerabilities, analysed=3)

        assert "**Scan:** 3 vulnerabilities — HIGH 2 · MEDIUM 1" in text
        assert "**In scope:** 3 after filters — HIGH 2 · MEDIUM 1" in text
        assert "**Upstream fix available:** 2 of 3" in text

    def test_in_scope_reflects_the_filtered_list(self) -> None:
        scan = self._mixed()
        highs = [v for v in scan.vulnerabilities if v.severity == "high"]
        text = render_risk_summary(scan, highs, analysed=2)

        assert "**Scan:** 3 vulnerabilities" in text
        assert "**In scope:** 2 after filters — HIGH 2" in text
        assert "**Analysed below:** top 2 of 2" in text

    def test_highest_severity_is_picked_by_rank_not_by_position(self) -> None:
        scan = _scan([_vuln("CVE-LOW", severity="low"), _vuln("CVE-CRIT", severity="critical")])
        text = render_risk_summary(scan, scan.vulnerabilities, analysed=2)

        assert "**Highest severity:** CVE-CRIT" in text

    def test_base_os_shown_when_known(self) -> None:
        scan = self._mixed()
        assert "(base OS: alpine 3.22.1)" in render_risk_summary(scan, scan.vulnerabilities, 3)

    def test_base_os_omitted_when_unknown(self) -> None:
        scan = _scan([_vuln()])
        assert "base OS" not in render_risk_summary(scan, scan.vulnerabilities, 1)


# ===========================================================================
# render_patch_table
# ===========================================================================


class TestPatchTable:
    def test_row_carries_manager_and_action(self) -> None:
        text = render_patch_table([_vuln("CVE-X", "libssl3", "high", "3.5.10-r0", "alpine")])

        assert "| CVE | Package | Installed | Fix | Severity | Manager | Action |" in text
        assert "| CVE-X | libssl3 | 1.37.0-r30 | 3.5.10-r0 | HIGH | apk | upgrade via apk |" in text

    def test_no_fix_row(self) -> None:
        text = render_patch_table([_vuln(fixed_in=None)])
        assert "| — | HIGH | apk | no fix available |" in text

    def test_compiled_in_row(self) -> None:
        go = _vuln("CVE-G", "stdlib", pkg_type="gobinary", installed="v1.26.4")
        text = render_patch_table([go])
        assert f"| {COMPILED} | rebuild with a patched release |" in text

    def test_pipes_in_cells_are_escaped(self) -> None:
        text = render_patch_table([_vuln(package="a|b")])
        assert "a\\|b" in text

    def test_header_caps_rows_to_vuln_cap(self) -> None:
        scan = _scan([_vuln(f"CVE-{i}") for i in range(5)])
        text = render_plan_header(scan, scan.vulnerabilities, vuln_cap=2)

        assert "CVE-1" in text
        assert "CVE-2" not in text
        assert "**Analysed below:** top 2 of 5" in text


# ===========================================================================
# Trivy JSON → OS family and package type
# ===========================================================================


class TestTrivyMetadata:
    def _raw(self, **extra) -> str:
        return json.dumps(
            {
                "Metadata": {"OS": {"Family": "alpine", "Name": "3.22.1"}},
                "Results": [
                    {
                        "Target": "grafana/k6:1.8.3 (alpine 3.22.1)",
                        "Class": "os-pkgs",
                        "Type": "alpine",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-1",
                                "PkgName": "busybox",
                                "InstalledVersion": "1.37.0-r30",
                                "FixedVersion": "1.37.0-r34",
                                "Severity": "HIGH",
                            }
                        ],
                    },
                    {
                        "Target": "usr/bin/k6",
                        "Class": "lang-pkgs",
                        "Type": "gobinary",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2",
                                "PkgName": "stdlib",
                                "InstalledVersion": "v1.26.4",
                                "FixedVersion": "1.26.12",
                                "Severity": "HIGH",
                            }
                        ],
                    },
                ],
                **extra,
            }
        )

    def test_extracts_os_and_package_types(self) -> None:
        from dockerpulse.adapters.trivy import parse_trivy_json

        result = parse_trivy_json(self._raw(), "grafana/k6:1.8.3")

        assert result.os_family == "alpine"
        assert result.os_name == "3.22.1"
        assert [v.pkg_type for v in result.vulnerabilities] == ["alpine", "gobinary"]

    def test_missing_metadata_leaves_os_unset(self) -> None:
        from dockerpulse.adapters.trivy import parse_trivy_json

        for raw in (json.dumps({"Results": []}), json.dumps({"Metadata": None, "Results": []})):
            result = parse_trivy_json(raw, "img")
            assert result.os_family is None
            assert result.os_name is None


# ===========================================================================
# OS context in the LLM prompt and plan header wiring
# ===========================================================================


def _heal(scan: ScanResult, output_format: str = "plan", **kwargs) -> tuple[str, str]:
    """Run run_heal with a fake provider; return (result, user prompt sent)."""
    from dockerpulse.core.orchestrator import run_heal

    provider = MagicMock()
    provider.complete.return_value = "MODEL-ANSWER"
    with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
        result = run_heal(scan, provider, output_format=output_format, **kwargs)
    return result, provider.complete.call_args[0][1]


class TestPromptContext:
    def test_base_os_line_with_manager(self) -> None:
        scan = _scan([_vuln()], os_family="alpine", os_name="3.22.1")
        _, prompt = _heal(scan)

        assert "Base OS: alpine 3.22.1 (package manager: apk)" in prompt

    def test_base_os_line_absent_without_os_info(self) -> None:
        _, prompt = _heal(_scan([_vuln()]))
        assert "Base OS" not in prompt

    def test_manager_suffix_on_cve_lines(self) -> None:
        scan = _scan([_vuln("CVE-OS"), _vuln("CVE-GO", "stdlib", pkg_type="gobinary")])
        _, prompt = _heal(scan)

        assert "CVE-OS | busybox 1.37.0-r30 → fix: 1.37.0-r34 | HIGH | apk" in prompt
        assert f"CVE-GO | stdlib 1.37.0-r30 → fix: 1.37.0-r34 | HIGH | {COMPILED}" in prompt

    def test_no_suffix_when_manager_unknown(self) -> None:
        _, prompt = _heal(_scan([_vuln(pkg_type=None)]))
        assert "→ fix: 1.37.0-r34 | HIGH\n" in prompt

    def test_no_fix_line_lists_unfixable_cves(self) -> None:
        scan = _scan([_vuln("CVE-FIX"), _vuln("CVE-NOFIX", fixed_in=None)])
        _, prompt = _heal(scan)

        assert "No-fix CVEs: CVE-NOFIX" in prompt

    def test_no_fix_line_says_none(self) -> None:
        _, prompt = _heal(_scan([_vuln()]))
        assert "No-fix CVEs: none" in prompt


class TestPlanHeaderWiring:
    def test_plan_is_header_plus_model_answer(self) -> None:
        result, _ = _heal(_scan([_vuln()]))

        assert result.startswith("## 1 · Risk Summary")
        assert "## 2 · Vulnerabilities to patch" in result
        assert result.endswith("MODEL-ANSWER")

    @pytest.mark.parametrize("fmt", ["dockerfile", "commands"])
    def test_other_formats_are_untouched(self, fmt: str) -> None:
        result, _ = _heal(_scan([_vuln()]), output_format=fmt)
        assert result == "MODEL-ANSWER"

    def test_stream_plan_yields_header_first(self) -> None:
        from dockerpulse.core.orchestrator import run_heal_stream

        provider = MagicMock()
        provider.stream_complete.return_value = iter(["tok"])
        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
            chunks = list(run_heal_stream(_scan([_vuln()]), provider))

        assert chunks[0].startswith("## 1 · Risk Summary")
        assert chunks[-1] == "tok"

    def test_stream_dockerfile_has_no_header(self) -> None:
        from dockerpulse.core.orchestrator import run_heal_stream

        provider = MagicMock()
        provider.stream_complete.return_value = iter(["FROM x"])
        with patch("dockerpulse.core.orchestrator.load_prompt", return_value="sys"):
            chunks = list(run_heal_stream(_scan([_vuln()]), provider, output_format="dockerfile"))

        assert chunks == ["FROM x"]


# ===========================================================================
# Image USER: parsing, docker inspect fallback, prompt line
# ===========================================================================


class TestDescribeUser:
    @pytest.mark.parametrize("user", ["", "0", "root", "ROOT", "0:0", "root:root", " "])
    def test_root_variants(self, user: str) -> None:
        assert describe_user(user) == "root"

    @pytest.mark.parametrize("user", ["12345", "app", "1000:1000", "nobody"])
    def test_non_root(self, user: str) -> None:
        assert describe_user(user) == f"{user} (non-root)"

    def test_unknown(self) -> None:
        assert describe_user(None) is None


class TestImageUser:
    def test_parsed_from_trivy_image_config(self) -> None:
        from dockerpulse.adapters.trivy import parse_trivy_json

        metadata = {"ImageConfig": {"config": {"User": "12345"}}}
        raw = json.dumps({"Metadata": metadata, "Results": []})

        assert parse_trivy_json(raw, "img").image_user == "12345"

    def test_absent_in_trivy_json_means_unknown(self) -> None:
        from dockerpulse.adapters.trivy import parse_trivy_json

        for raw in (
            json.dumps({"Results": []}),
            json.dumps({"Metadata": {"ImageConfig": {"config": {}}}, "Results": []}),
            json.dumps({"Metadata": {"ImageConfig": None}, "Results": []}),
        ):
            assert parse_trivy_json(raw, "img").image_user is None

    def test_get_user_strips_docker_output(self) -> None:
        from dockerpulse.adapters.trivy import TrivyScanner

        for stdout, expected in (("12345\n", "12345"), ("\n", "")):
            proc = MagicMock(returncode=0, stdout=stdout)
            with (
                patch("dockerpulse.adapters.trivy.shutil.which", return_value="/usr/bin/docker"),
                patch("dockerpulse.adapters.trivy.subprocess.run", return_value=proc),
            ):
                assert TrivyScanner._get_user("app:1") == expected

    def test_get_user_is_none_when_docker_fails_or_is_missing(self) -> None:
        from dockerpulse.adapters.trivy import TrivyScanner

        failed = MagicMock(returncode=1, stdout="")
        with (
            patch("dockerpulse.adapters.trivy.shutil.which", return_value="/usr/bin/docker"),
            patch("dockerpulse.adapters.trivy.subprocess.run", return_value=failed),
        ):
            assert TrivyScanner._get_user("ghost:1") is None
        with patch("dockerpulse.adapters.trivy.shutil.which", return_value=None):
            assert TrivyScanner._get_user("app:1") is None

    def _scan_with(self, trivy_json: str, inspect_user: str) -> tuple[ScanResult, int]:
        from dockerpulse.adapters.trivy import TrivyScanner

        user_calls = {"n": 0}

        def fake_run(cmd, **_kwargs):
            if "inspect" in cmd and "{{.Config.User}}" in cmd:
                user_calls["n"] += 1
                return MagicMock(returncode=0, stdout=inspect_user)
            if "inspect" in cmd:
                return MagicMock(returncode=0, stdout="sha256:localid")
            return MagicMock(returncode=0, stdout=trivy_json, stderr="")

        with (
            patch("dockerpulse.adapters.trivy.shutil.which", return_value="/usr/bin/trivy"),
            patch("dockerpulse.adapters.trivy.subprocess.run", side_effect=fake_run),
        ):
            return TrivyScanner().scan("app:1"), user_calls["n"]

    def test_scan_falls_back_to_docker_inspect(self) -> None:
        trivy_json = json.dumps({"Metadata": {"RepoDigests": ["app@sha256:1"]}, "Results": []})

        result, calls = self._scan_with(trivy_json, "12345\n")

        assert result.image_user == "12345"
        assert calls == 1

    def test_scan_keeps_the_user_trivy_reported(self) -> None:
        trivy_json = json.dumps(
            {
                "Metadata": {
                    "RepoDigests": ["app@sha256:1"],
                    "ImageConfig": {"config": {"User": "app"}},
                },
                "Results": [],
            }
        )

        result, calls = self._scan_with(trivy_json, "12345\n")

        assert result.image_user == "app"
        assert calls == 0


class TestImageUserInPrompt:
    def test_non_root_user_line(self) -> None:
        _, prompt = _heal(_scan([_vuln()], image_user="12345"))
        assert "Image user: 12345 (non-root)" in prompt

    def test_root_user_line(self) -> None:
        _, prompt = _heal(_scan([_vuln()], image_user=""))
        assert "Image user: root" in prompt

    def test_no_line_when_unknown(self) -> None:
        _, prompt = _heal(_scan([_vuln()]))
        assert "Image user" not in prompt
