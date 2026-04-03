import subprocess

from mcp.server.fastmcp import FastMCP

from src.core.trivy import run_trivy_scan
from src.utils.parser import parse_trivy_json

mcp = FastMCP("docker-pulse")


@mcp.tool()
def trivy_scan(image: str) -> dict:
    """Scan a Docker image for CVEs using Trivy. Returns structured vulnerability data."""
    raw = run_trivy_scan(image)
    result = parse_trivy_json(raw, image)
    return result.model_dump()


@mcp.tool()
def get_image_history(image: str) -> str:
    """Get Docker image layer history to analyze size and layer composition."""
    result = subprocess.run(
        ["docker", "history", "--no-trunc", image],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError(f"docker history failed: {result.stderr}")
    return result.stdout

        return None

