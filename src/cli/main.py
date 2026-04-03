import typer
from rich.console import Console
from rich.table import Table
from rich import box

app = typer.Typer(help="DockerPulse: AI-powered Container SRE", no_args_is_help=True)
console = Console()

_SEVERITY_COLOR = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "green",
    "unknown": "dim",
}


@app.command()
def scan(
    image: str = typer.Argument(..., help="Docker image name (e.g. nginx:latest)"),
):
    """Scan an image for CVEs with Trivy and display a summary table."""
    from src.core.orchestrator import run_scan

    console.print(f"\n[bold cyan]🔍 Scanning[/] [white]{image}[/] [bold cyan]...[/]\n")
    try:
        result = run_scan(image)
    except RuntimeError as e:
        console.print(f"[bold red]Error:[/] {e}")
        raise typer.Exit(1)

    if not result.vulnerabilities:
        console.print("[bold green]✅ No vulnerabilities found.[/]")
        return

    table = Table(
        "CVE ID", "Package", "Installed", "Fix", "Severity",
        box=box.ROUNDED,
        show_lines=True,
    )
    for v in result.vulnerabilities:
        color = _SEVERITY_COLOR.get(v.severity, "white")
        table.add_row(
            v.id,
            v.package,
            v.current_version,
            v.fixed_in or "[dim]N/A[/]",
            f"[{color}]{v.severity.upper()}[/]",
        )

    console.print(table)
    console.print(
        f"\n[bold]Total:[/] {len(result.vulnerabilities)} vulnerabilities in [cyan]{image}[/]\n"
    )


@app.command()
def heal(
    image: str = typer.Argument(..., help="Docker image to scan and heal"),
    model: str = typer.Option("deepseek-coder:6.7b", "--model", "-m", help="Ollama model to use"),
):
    """Scan an image and generate an AI-powered remediation plan via Ollama."""
    from src.core.orchestrator import run_scan, run_heal
    from src.providers.ollama import OllamaProvider

    console.print(f"\n[bold cyan]🔍 Scanning[/] [white]{image}[/] [bold cyan]...[/]")
    try:
        result = run_scan(image)
    except RuntimeError as e:
        console.print(f"[bold red]Error:[/] {e}")
        raise typer.Exit(1)

    console.print(f"Found [bold]{len(result.vulnerabilities)}[/] vulnerabilities.\n")
    console.print(f"[bold yellow]🤖 Generating remediation plan with[/] [white]{model}[/] [bold yellow]...[/]\n")

    try:
        plan = run_heal(result, OllamaProvider(model=model))
    except Exception as e:
        console.print(f"[bold red]LLM error:[/] {e}")
        raise typer.Exit(1)

    console.print(plan)


@app.command()
def serve():
    """Start the DockerPulse MCP server (for use with Claude Desktop / MCP clients)."""
    from src.mcp.server import mcp

    console.print("[bold green]🚀 Starting DockerPulse MCP server...[/]")
    mcp.run()


if __name__ == "__main__":
    app()

