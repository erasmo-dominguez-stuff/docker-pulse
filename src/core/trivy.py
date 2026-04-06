import shutil
import subprocess


def run_trivy_scan(target: str) -> str:
    """Run a Trivy image scan. Uses the native binary if available, falls back to Docker."""
    if shutil.which("trivy"):
        return _run_native(target)
    if shutil.which("docker"):
        return _run_via_docker(target)
    raise RuntimeError(
        "trivy not found in PATH and Docker is not available.\n"
        "Install trivy: https://aquasecurity.github.io/trivy/latest/getting-started/installation/"
    )


def _run_native(target: str) -> str:
    result = subprocess.run(
        ["trivy", "image", "--format", "json", "--quiet", target],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0:
        raise RuntimeError(f"Trivy scan failed:\n{result.stderr}")
    return result.stdout


def _run_via_docker(target: str) -> str:
    """Fallback: run trivy inside Docker. Requires Docker socket access."""
    result = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            "/var/run/docker.sock:/var/run/docker.sock",
            "aquasec/trivy:0.69.3",  # pinned — update alongside Dockerfile
            "image",
            "--format",
            "json",
            "--quiet",
            target,
        ],
        capture_output=True,
        text=True,
        timeout=300,  # longer: first run pulls the trivy image
    )
    if result.returncode != 0:
        raise RuntimeError(f"Trivy scan (Docker fallback) failed:\n{result.stderr}")
    return result.stdout
