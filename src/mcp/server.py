import subprocess

from mcp.server.fastmcp import FastMCP

from src.utils.parser import parse_trivy_json

mcp = FastMCP("docker-pulse")



# Deprecated: trivy_scan tool removed. Use parse_trivy_json directly if needed.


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
