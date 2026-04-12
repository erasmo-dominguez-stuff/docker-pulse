from mcp.server.fastmcp import FastMCP

mcp = FastMCP("docker-pulse")


@mcp.tool()
def scan_image(image: str) -> dict:
    """Scan a Docker image for vulnerabilities using Trivy.

    Returns a structured JSON with target, scanner name, and vulnerability list.
    """
    from src.core.factory import create_scanner
    from src.core.orchestrator import run_scan

    scanner = create_scanner()
    result = run_scan(scanner, image)
    return result.model_dump()


@mcp.tool()
def heal_image(
    image: str,
    severity: str | None = None,
    fix_only: bool = False,
    output_format: str = "plan",
) -> str:
    """Generate an AI-powered remediation plan for a Docker image.

    Scans the image, then asks a local LLM for a fix.
    output_format: 'plan' | 'dockerfile' | 'commands'.
    """
    from src.core.factory import create_provider, create_scanner
    from src.core.orchestrator import run_heal, run_scan
    from src.utils.config import load_config

    cfg = load_config()
    scanner = create_scanner()
    result = run_scan(scanner, image)
    provider = create_provider(
        model=cfg.model,
        api_key=cfg.provider_api_key,
        provider_base_url=cfg.provider_base_url,
        ollama_base_url=cfg.ollama_base_url,
    )

    severities = [s.strip().lower() for s in severity.split(",")] if severity else None
    return run_heal(
        result, provider, severities=severities, fix_only=fix_only, output_format=output_format
    )


@mcp.tool()
def get_image_history(image: str) -> str:
    """Get Docker image layer history to analyze size and layer composition."""
    from src.adapters.docker_history import DockerHistoryAdapter

    return DockerHistoryAdapter().get_history(image)
