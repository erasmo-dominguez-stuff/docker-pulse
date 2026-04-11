import subprocess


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
