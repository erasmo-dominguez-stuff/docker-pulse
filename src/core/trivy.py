import subprocess
import shutil


def run_trivy_scan(target: str) -> str:
    if not shutil.which("trivy"):
        raise RuntimeError("trivy not found in PATH. Install it: https://aquasecurity.github.io/trivy")

    result = subprocess.run(
        ["trivy", "image", "--format", "json", "--quiet", target],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0:
        raise RuntimeError(f"Trivy scan failed:\n{result.stderr}")
    return result.stdout
