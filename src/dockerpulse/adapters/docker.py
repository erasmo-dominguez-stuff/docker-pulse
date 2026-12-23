import shutil
import subprocess
import tempfile
from pathlib import Path

from dockerpulse.ports.image_builder import ImageBuilder
from dockerpulse.utils.trace import get_logger

_log = get_logger("docker")

# Safety-net timeout (seconds) for `docker build`.
_BUILD_TIMEOUT = 900
# Lines of build output kept in the error message.
_ERROR_TAIL_LINES = 25


class DockerHistoryAdapter:
    """Adapter: run 'docker history' to inspect image layers."""

    def get_history(self, image: str) -> str:
        result = subprocess.run(
            ["docker", "history", "--no-trunc", image],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            raise RuntimeError(f"docker history failed: {result.stderr}")
        return result.stdout


class DockerImageBuilder(ImageBuilder):
    """Adapter: build images with the local ``docker`` CLI.

    The Dockerfile is built from an empty temporary directory, so a ``COPY`` or
    ``ADD`` of local files fails instead of silently picking up whatever happens
    to be in the working directory.
    """

    def build(self, dockerfile: str, tag: str) -> None:
        if not shutil.which("docker"):
            raise RuntimeError("docker not found — it is required to build the patched image.")
        with tempfile.TemporaryDirectory(prefix="dockerpulse-verify-") as context:
            (Path(context) / "Dockerfile").write_text(dockerfile, encoding="utf-8")
            cmd = ["docker", "build", "--progress=plain", "--tag", tag, context]
            _log.debug("running: %s", " ".join(cmd))
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=_BUILD_TIMEOUT)
            except subprocess.TimeoutExpired:
                raise RuntimeError(f"docker build timed out after {_BUILD_TIMEOUT}s.")
        if proc.returncode != 0:
            tail = "\n".join(proc.stderr.strip().splitlines()[-_ERROR_TAIL_LINES:])
            raise RuntimeError(f"docker build failed:\n{tail}")

    def remove(self, tag: str) -> None:
        try:
            subprocess.run(
                ["docker", "rmi", "--force", tag],
                capture_output=True,
                text=True,
                timeout=60,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            _log.debug("could not remove %s: %s", tag, exc)
