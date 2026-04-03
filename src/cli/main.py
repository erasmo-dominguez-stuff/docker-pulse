import os
import shutil

import typer
from rich import box
from rich.console import Console
from rich.table import Table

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

    with console.status(f"[bold cyan]Scanning {image} with Trivy...[/]"):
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
    image: str = typer.Argument(..., help="Docker image to scan and get a remediation plan for"),
    model: str = typer.Option("deepseek-coder:6.7b", "--model", "-m", help="Ollama model to use"),
):
    """Scan an image and stream an AI-powered remediation plan via Ollama.

    This command analyses the vulnerabilities found and generates a remediation
    plan (Dockerfile changes, package upgrades). It does NOT modify your image.
    """
    from src.core.orchestrator import run_heal_stream, run_scan
    from src.providers.ollama import OllamaProvider

    with console.status(f"[bold cyan]Scanning {image} with Trivy...[/]"):
        try:
            result = run_scan(image)
        except RuntimeError as e:
            console.print(f"[bold red]Error:[/] {e}")
            raise typer.Exit(1)

    total = len(result.vulnerabilities)
    if total == 0:
        console.print("[bold green]✅ No vulnerabilities found. Nothing to remediate.[/]")
        return

    # Show a quick severity breakdown before streaming
    from collections import Counter
    counts = Counter(v.severity for v in result.vulnerabilities)
    _order = ["critical", "high", "medium", "low", "unknown"]
    breakdown = "  ".join(
        f"[{_SEVERITY_COLOR.get(s, 'white')}]{s.upper()}: {n}[/]"
        for s, n in sorted(
            counts.items(),
            key=lambda x: _order.index(x[0]) if x[0] in _order else 99,
        )
    )
    console.print(f"\n[bold]Found {total} vulnerabilities:[/]  {breakdown}")
    if total > 20:
        console.print(f"[dim](sending top 20 of {total} to the LLM)[/]")
    console.print(f"\n[bold yellow]🤖 Generating remediation plan with {model}...[/]\n")

    provider = OllamaProvider(model=model)
    try:
        for chunk in run_heal_stream(result, provider):
            print(chunk, end="", flush=True)
        print()  # final newline
    except Exception as e:
        console.print(f"\n[bold red]LLM error:[/] {e}")
        raise typer.Exit(1)


@app.command()
def doctor():
    """Check that all required dependencies are installed and reachable."""
    import httpx

    all_ok = True

    # --- Trivy ---
    if shutil.which("trivy"):
        import subprocess
        v = subprocess.run(["trivy", "--version"], capture_output=True, text=True)
        ver = v.stdout.splitlines()[0] if v.returncode == 0 else "unknown"
        console.print(f"[green]✅ trivy[/]    {ver}")
    elif shutil.which("docker"):
        console.print(
            "[yellow]⚠  trivy[/]    binary not found"
            " — will use Docker fallback (first scan pulls the image)"
        )
    else:
        console.print("[red]❌ trivy[/]    not found  →  brew install trivy")
        all_ok = False

    # --- Ollama ---
    raw_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
    base_url = raw_url.rstrip("/").removesuffix("/v1")
    try:
        resp = httpx.get(f"{base_url}/api/tags", timeout=3)
        models = [m["name"] for m in resp.json().get("models", [])]
        console.print(f"[green]✅ ollama[/]   running at {base_url}")
        if models:
            console.print(f"   Models: {', '.join(models)}")
        else:
            console.print("   [yellow]⚠  No models installed[/]  →  ollama pull deepseek-coder:6.7b")  # noqa: E501
            all_ok = False
    except Exception:
        console.print(f"[red]❌ ollama[/]   not reachable at {base_url}  →  ollama serve")
        all_ok = False

    console.print()
    if all_ok:
        console.print("[bold green]All dependencies OK — ready to scan![/]")
    else:
        console.print("[bold yellow]Fix the issues above before running heal.[/]")
        raise typer.Exit(1)


@app.command()
def serve():
    """Start the DockerPulse MCP server (for use with Claude Desktop / MCP clients)."""
    from src.mcp.server import mcp

    console.print("[bold green]🚀 Starting DockerPulse MCP server...[/]")
    mcp.run()


if __name__ == "__main__":
    app()

