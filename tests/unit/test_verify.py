"""
Tests for the verification loop behind `heal --verify`: Dockerfile extraction,
the build → re-scan → compare logic, the Docker build adapter and the CLI wiring.

Docker, Trivy and the LLM are all mocked or faked.
"""

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import typer.testing

from dockerpulse.cli.main import app
from dockerpulse.core.verify import (
    VerifyReport,
    check_base_image,
    extract_dockerfile,
    run_verify,
)
from dockerpulse.models import ScanResult, Vulnerability
from dockerpulse.ports.image_builder import ImageBuilder
from dockerpulse.ports.scanner import Scanner

runner = typer.testing.CliRunner()

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _vuln(cve_id: str, package: str = "busybox", severity: str = "high") -> Vulnerability:
    return Vulnerability(
        id=cve_id,
        package=package,
        current_version="1.0",
        fixed_in="1.1",
        severity=severity,
        description="",
    )


def _scan(*vulns: Vulnerability, target: str = "app:1") -> ScanResult:
    return ScanResult(target=target, scanner="trivy", vulnerabilities=list(vulns))


class FakeBuilder(ImageBuilder):
    def __init__(self, error: str | None = None) -> None:
        self.error = error
        self.built: list[tuple[str, str]] = []
        self.removed: list[str] = []

    def build(self, dockerfile: str, tag: str) -> None:
        self.built.append((dockerfile, tag))
        if self.error:
            raise RuntimeError(self.error)

    def remove(self, tag: str) -> None:
        self.removed.append(tag)


class FakeScanner(Scanner):
    def __init__(self, result: ScanResult | None = None, error: str | None = None) -> None:
        self.result = result
        self.error = error
        self.scanned: list[str] = []

    def scan(self, image: str) -> ScanResult:
        self.scanned.append(image)
        if self.error:
            raise RuntimeError(self.error)
        assert self.result is not None
        return self.result


# ===========================================================================
# extract_dockerfile
# ===========================================================================


class TestExtractDockerfile:
    def test_takes_the_fenced_block_and_drops_trailing_prose(self) -> None:
        body = "FROM alpine:3.22\nRUN apk add --no-cache busybox=1.1\n"
        text = f"```dockerfile\n{body}```\nThis fixes it."
        assert extract_dockerfile(text) == body

    def test_fence_tag_is_case_insensitive(self) -> None:
        assert extract_dockerfile("```Dockerfile\nFROM x\n```") == "FROM x\n"

    def test_unfenced_output_starts_at_first_from(self) -> None:
        text = "Here is the file:\n\nFROM debian:12\nRUN true\n"
        assert extract_dockerfile(text) == "FROM debian:12\nRUN true\n"

    def test_strips_a_trailing_comment_from_the_from_line(self) -> None:
        text = "```dockerfile\nFROM alpine:3.22   # TODO: pin to digest\nRUN true\n```"
        assert extract_dockerfile(text) == "FROM alpine:3.22\nRUN true\n"

    def test_keeps_full_line_comments_above_from(self) -> None:
        text = "```dockerfile\n# TODO: pin to digest\nFROM alpine:3.22\n```"
        assert extract_dockerfile(text) == "# TODO: pin to digest\nFROM alpine:3.22\n"

    def test_returns_none_without_a_from_line(self) -> None:
        assert extract_dockerfile("No docker here, just advice.") is None

    def test_returns_none_for_a_fence_without_from(self) -> None:
        assert extract_dockerfile("```dockerfile\nRUN true\n```") is None


# ===========================================================================
# check_base_image
# ===========================================================================


class TestCheckBaseImage:
    def _scan(self, target: str = "grafana/k6:1.8.3", digest: str | None = None) -> ScanResult:
        return ScanResult(target=target, scanner="trivy", vulnerabilities=[], digest=digest)

    def test_same_image_and_tag_passes(self) -> None:
        assert check_base_image("FROM grafana/k6:1.8.3\nRUN true\n", self._scan()) is None

    def test_other_image_is_rejected(self) -> None:
        error = check_base_image("FROM alpine:3.23.4\n", self._scan())

        assert error is not None
        assert "alpine:3.23.4" in error and "grafana/k6:1.8.3" in error

    def test_other_tag_is_rejected(self) -> None:
        assert check_base_image("FROM grafana/k6:1.9.0\n", self._scan()) is not None

    def test_missing_tag_means_latest(self) -> None:
        assert check_base_image("FROM nginx\n", self._scan("nginx:latest")) is None
        assert check_base_image("FROM nginx:latest\n", self._scan("nginx")) is None
        assert check_base_image("FROM nginx:1.27\n", self._scan("nginx")) is not None

    def test_docker_hub_prefixes_are_equivalent(self) -> None:
        scan = self._scan("nginx:latest")
        assert check_base_image("FROM docker.io/library/nginx:latest\n", scan) is None

    def test_registry_port_is_not_mistaken_for_a_tag(self) -> None:
        scan = self._scan("localhost:5000/app:1")
        assert check_base_image("FROM localhost:5000/app:1\n", scan) is None
        assert check_base_image("FROM localhost:5000/other:1\n", scan) is not None

    def test_pinned_digest_must_be_the_scanned_one(self) -> None:
        scan = self._scan(digest="grafana/k6@sha256:aaa")

        assert check_base_image("FROM grafana/k6@sha256:aaa\n", scan) is None
        assert check_base_image("FROM grafana/k6:1.8.3@sha256:aaa\n", scan) is None
        assert check_base_image("FROM grafana/k6@sha256:bbb\n", scan) is not None

    def test_digest_target_cannot_be_downgraded_to_a_tag(self) -> None:
        scan = self._scan("app@sha256:aaa")
        assert check_base_image("FROM app:latest\n", scan) is not None
        assert check_base_image("FROM app@sha256:aaa\n", scan) is None

    def test_platform_flag_and_stage_alias_are_ignored(self) -> None:
        dockerfile = "FROM --platform=linux/amd64 grafana/k6:1.8.3 AS final\n"
        assert check_base_image(dockerfile, self._scan()) is None

    def test_final_stage_decides(self) -> None:
        scan = self._scan()
        assert check_base_image("FROM golang:1.22 AS build\nFROM grafana/k6:1.8.3\n", scan) is None
        assert check_base_image("FROM grafana/k6:1.8.3 AS a\nFROM alpine:3\n", scan) is not None

    def test_comment_lines_are_not_from_instructions(self) -> None:
        dockerfile = "# FROM alpine:3\nFROM grafana/k6:1.8.3\n"
        assert check_base_image(dockerfile, self._scan()) is None

    def test_no_from_is_an_error(self) -> None:
        assert "no FROM" in (check_base_image("RUN true\n", self._scan()) or "")


# ===========================================================================
# run_verify
# ===========================================================================


class TestRunVerify:
    def test_computes_fixed_remaining_and_introduced(self) -> None:
        before = _scan(_vuln("CVE-FIXED"), _vuln("CVE-STAYS"))
        after = _scan(_vuln("CVE-STAYS"), _vuln("CVE-NEW"))
        builder, scanner = FakeBuilder(), FakeScanner(after)

        report = run_verify("FROM app:1\n", before, scanner, builder)

        assert report.ok
        assert [v.id for v in report.fixed] == ["CVE-FIXED"]
        assert [v.id for v in report.remaining] == ["CVE-STAYS"]
        assert [v.id for v in report.introduced] == ["CVE-NEW"]

    def test_builds_scans_and_removes_the_same_tag(self) -> None:
        builder, scanner = FakeBuilder(), FakeScanner(_scan())

        report = run_verify("FROM app:1\n", _scan(_vuln("CVE-1")), scanner, builder)

        assert builder.built == [("FROM app:1\n", report.tag)]
        assert scanner.scanned == [report.tag]
        assert builder.removed == [report.tag]

    def test_changed_base_image_is_rejected_without_building(self) -> None:
        builder, scanner = FakeBuilder(), FakeScanner(_scan())

        report = run_verify("FROM alpine:3\n", _scan(_vuln("CVE-1")), scanner, builder)

        assert not report.ok
        assert report.base_image_error is not None
        assert builder.built == []
        assert scanner.scanned == []

    def test_build_failure_skips_the_scan_but_cleans_up(self) -> None:
        builder, scanner = FakeBuilder(error="boom"), FakeScanner(_scan())

        report = run_verify("FROM app:1\n", _scan(_vuln("CVE-1")), scanner, builder)

        assert not report.ok
        assert report.build_error == "boom"
        assert scanner.scanned == []
        assert builder.removed == [report.tag]

    def test_scan_failure_reports_error_and_cleans_up(self) -> None:
        builder, scanner = FakeBuilder(), FakeScanner(error="trivy died")

        report = run_verify("FROM app:1\n", _scan(_vuln("CVE-1")), scanner, builder)

        assert not report.ok
        assert report.scan_error == "trivy died"
        assert report.build_error is None
        assert builder.removed == [report.tag]

    def test_same_filters_apply_before_and_after(self) -> None:
        before = _scan(_vuln("CVE-HIGH"), _vuln("CVE-LOW", severity="low"))
        after = _scan(_vuln("CVE-LOW", severity="low"), _vuln("CVE-LOW2", severity="low"))

        report = run_verify(
            "FROM app:1\n", before, FakeScanner(after), FakeBuilder(), severities=["high"]
        )

        assert [v.id for v in report.fixed] == ["CVE-HIGH"]
        assert report.remaining == []
        assert report.introduced == []

    def test_fix_only_filter_is_applied(self) -> None:
        no_fix = _vuln("CVE-NOFIX").model_copy(update={"fixed_in": None})
        before = _scan(_vuln("CVE-FIX"), no_fix)
        after = _scan(no_fix)

        report = run_verify(
            "FROM app:1\n", before, FakeScanner(after), FakeBuilder(), fix_only=True
        )

        assert [v.id for v in report.fixed] == ["CVE-FIX"]
        assert report.remaining == []

    def test_not_sent_counts_remaining_beyond_the_vuln_cap(self) -> None:
        before = _scan(_vuln("CVE-1"), _vuln("CVE-2"), _vuln("CVE-3"))
        after = _scan(_vuln("CVE-1"), _vuln("CVE-3"))

        report = run_verify("FROM app:1\n", before, FakeScanner(after), FakeBuilder(), vuln_cap=1)

        # CVE-1 was sent to the LLM; CVE-3 was not.
        assert [v.id for v in report.remaining] == ["CVE-1", "CVE-3"]
        assert report.not_sent == 1

    def test_same_cve_in_two_packages_is_tracked_separately(self) -> None:
        before = _scan(_vuln("CVE-1", "busybox"), _vuln("CVE-1", "ssl_client"))
        after = _scan(_vuln("CVE-1", "ssl_client"))

        report = run_verify("FROM app:1\n", before, FakeScanner(after), FakeBuilder())

        assert [(v.id, v.package) for v in report.fixed] == [("CVE-1", "busybox")]
        assert [(v.id, v.package) for v in report.remaining] == [("CVE-1", "ssl_client")]


# ===========================================================================
# DockerImageBuilder
# ===========================================================================


class TestDockerImageBuilder:
    def _builder(self):
        from dockerpulse.adapters.docker import DockerImageBuilder

        return DockerImageBuilder()

    def test_builds_from_a_temp_context_containing_the_dockerfile(self) -> None:
        seen: dict[str, str] = {}

        def fake_run(cmd, **kwargs):
            context = Path(cmd[-1])
            seen["dockerfile"] = (context / "Dockerfile").read_text()
            seen["files"] = ",".join(sorted(p.name for p in context.iterdir()))
            seen["cmd"] = " ".join(cmd[:-1])
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            patch("dockerpulse.adapters.docker.shutil.which", return_value="/usr/bin/docker"),
            patch("dockerpulse.adapters.docker.subprocess.run", side_effect=fake_run),
        ):
            self._builder().build("FROM x\n", "verify:abc")

        assert seen["dockerfile"] == "FROM x\n"
        assert seen["files"] == "Dockerfile"  # nothing else leaks into the build context
        assert seen["cmd"] == "docker build --progress=plain --tag verify:abc"

    def test_failure_raises_with_the_tail_of_stderr(self) -> None:
        stderr = "\n".join(f"line {i}" for i in range(100))
        proc = subprocess.CompletedProcess([], 1, "", stderr)

        with (
            patch("dockerpulse.adapters.docker.shutil.which", return_value="/usr/bin/docker"),
            patch("dockerpulse.adapters.docker.subprocess.run", return_value=proc),
            pytest.raises(RuntimeError, match="docker build failed") as exc,
        ):
            self._builder().build("FROM x\n", "t")

        assert "line 99" in str(exc.value)
        assert "line 0\n" not in str(exc.value)

    def test_timeout_raises(self) -> None:
        with (
            patch("dockerpulse.adapters.docker.shutil.which", return_value="/usr/bin/docker"),
            patch(
                "dockerpulse.adapters.docker.subprocess.run",
                side_effect=subprocess.TimeoutExpired("docker", 1),
            ),
            pytest.raises(RuntimeError, match="timed out"),
        ):
            self._builder().build("FROM x\n", "t")

    def test_missing_docker_raises(self) -> None:
        with (
            patch("dockerpulse.adapters.docker.shutil.which", return_value=None),
            pytest.raises(RuntimeError, match="docker not found"),
        ):
            self._builder().build("FROM x\n", "t")

    def test_remove_runs_rmi_and_never_raises(self) -> None:
        with patch("dockerpulse.adapters.docker.subprocess.run") as run:
            self._builder().remove("verify:abc")
        assert run.call_args[0][0] == ["docker", "rmi", "--force", "verify:abc"]

        with patch("dockerpulse.adapters.docker.subprocess.run", side_effect=OSError("gone")):
            self._builder().remove("verify:abc")  # must not raise


# ===========================================================================
# heal --verify (CLI)
# ===========================================================================


def _config():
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


@pytest.fixture(autouse=True)
def _reset_cached_config():
    import dockerpulse.cli.main as cli_mod

    cli_mod._cfg = None
    yield
    cli_mod._cfg = None


def _heal_patches(stream: list[str], docker: str | None = "/usr/bin/docker"):
    """Patches for a heal run that finds two CVEs and streams *stream*."""
    scan = _scan(_vuln("CVE-1"), _vuln("CVE-2"))
    return (
        patch("dockerpulse.cli.main._config", return_value=_config()),
        patch("dockerpulse.cli.main._check_trivy"),
        patch("dockerpulse.cli.main._check_ollama"),
        patch("dockerpulse.cli.main.shutil.which", return_value=docker),
        patch("dockerpulse.core.orchestrator.run_scan", return_value=scan),
        patch("dockerpulse.core.factory.create_scanner", return_value=MagicMock()),
        patch("dockerpulse.core.factory.create_provider", return_value=MagicMock()),
        patch("dockerpulse.core.orchestrator.run_heal_stream", return_value=iter(stream)),
    )


def _run(args: list[str], stream: list[str], report: VerifyReport | None = None, docker="docker"):
    from contextlib import ExitStack

    docker_path = "/usr/bin/docker" if docker == "docker" else None
    with ExitStack() as stack:
        for p in _heal_patches(stream, docker_path):
            stack.enter_context(p)
        run_verify_mock = stack.enter_context(
            patch("dockerpulse.core.verify.run_verify", return_value=report)
        )
        result = runner.invoke(app, ["heal", "nginx:latest", *args])
    return result, run_verify_mock


class TestHealVerifyCli:
    def test_requires_dockerfile_output(self) -> None:
        result, run_verify_mock = _run(["--verify"], ["plan text"])

        assert result.exit_code == 1
        assert "--verify requires --output dockerfile" in result.output
        run_verify_mock.assert_not_called()

    def test_requires_docker(self) -> None:
        result, run_verify_mock = _run(
            ["--output", "dockerfile", "--verify"], ["FROM x"], docker=None
        )

        assert result.exit_code == 1
        assert "needs Docker" in result.output
        run_verify_mock.assert_not_called()

    def test_reports_fixed_remaining_and_new(self) -> None:
        report = VerifyReport(
            tag="t",
            fixed=[_vuln("CVE-1")],
            remaining=[_vuln("CVE-2")],
            introduced=[],
            not_sent=1,
        )
        stream = ["```dockerfile\nFROM nginx:latest\nRUN true\n```"]

        result, run_verify_mock = _run(["--output", "dockerfile", "--verify"], stream, report)

        assert result.exit_code == 0
        assert "Fixed:" in result.output and "CVE-1" in result.output
        assert "Remaining:" in result.output and "1 not sent to the LLM" in result.output
        assert "New:" in result.output
        assert run_verify_mock.call_args[0][0] == "FROM nginx:latest\nRUN true\n"

    def test_build_failure_exits_with_error(self) -> None:
        report = VerifyReport(tag="t", build_error="RUN apk add nope: not found")

        result, _ = _run(["--output", "dockerfile", "--verify"], ["FROM nginx\n"], report)

        assert result.exit_code == 1
        assert "does not build" in result.output
        assert "apk add nope" in result.output

    def test_changed_base_image_exits_with_error(self) -> None:
        report = VerifyReport(
            tag="", base_image_error="The model changed the base image: FROM alpine:3 is wrong."
        )

        result, _ = _run(["--output", "dockerfile", "--verify"], ["FROM alpine:3\n"], report)

        assert result.exit_code == 1
        assert "changed the base image" in result.output

    def test_scan_failure_exits_with_error(self) -> None:
        report = VerifyReport(tag="t", scan_error="trivy died")

        result, _ = _run(["--output", "dockerfile", "--verify"], ["FROM nginx\n"], report)

        assert result.exit_code == 1
        assert "re-scanning it failed" in result.output

    def test_no_dockerfile_in_output_exits_with_error(self) -> None:
        result, run_verify_mock = _run(
            ["--output", "dockerfile", "--verify"], ["sorry, cannot help"]
        )

        assert result.exit_code == 1
        assert "No Dockerfile found" in result.output
        run_verify_mock.assert_not_called()

    def test_without_the_flag_nothing_is_built(self) -> None:
        result, run_verify_mock = _run(["--output", "dockerfile"], ["FROM nginx\n"])

        assert result.exit_code == 0
        run_verify_mock.assert_not_called()
