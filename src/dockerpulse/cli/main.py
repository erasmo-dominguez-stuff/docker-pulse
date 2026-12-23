import os
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
import typer
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

if TYPE_CHECKING:
    from dockerpulse.models import ScanResult

app = typer.Typer(
    help="DockerPulse: AI-powered Container SRE",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


@app.callback()
def _main_callback(
    verbose: bool = typer.Option(
        False, "--verbose", "-v", help="Show trace output (debug)", is_eager=False
    ),
) -> None:
    from dockerpulse.utils.trace import setup_logging

    setup_logging(verbose)


# ── Pre-flight helpers ────────────────────────────────────────────────────────


def _check_trivy() -> None:
    """Abort with a clear message if neither trivy nor docker is available."""
    from dockerpulse.utils.trace import get_logger

    log = get_logger("cli")
    if shutil.which("trivy"):
        log.debug("trivy found at %s", shutil.which("trivy"))
        return
    if shutil.which("docker"):
        log.debug("trivy not found — using Docker fallback")
        console.print(
            "[yellow]⚠  trivy binary not found[/] — using Docker fallback"
            " (first scan will pull aquasec/trivy)."
        )
        return
    console.print(
        "[bold red]❌ trivy not found.[/]\n"
        "   Install it:  [cyan]brew install trivy[/]\n"
        "   Or Docker must be running for the fallback to work."
    )
    raise typer.Exit(1)


def _check_ollama(model: str) -> None:
    """Abort with a clear message if Ollama is unreachable or the model is missing."""
    from dockerpulse.utils.trace import get_logger

    log = get_logger("cli")
    raw_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
    base_url = raw_url.rstrip("/").removesuffix("/v1")
    log.debug("checking ollama at %s", base_url)
    try:
        resp = httpx.get(f"{base_url}/api/tags", timeout=3)
        resp.raise_for_status()
        models = [m["name"] for m in resp.json().get("models", [])]
    except Exception:
        console.print(
            f"[bold red]❌ Ollama is not running[/] (expected at [cyan]{base_url}[/]).\n"
            "   Start it:  [cyan]ollama serve[/]"
        )
        raise typer.Exit(1)

    if not models:
        console.print(
            "[bold red]❌ Ollama has no models installed.[/]\n"
            f"   Pull one:  [cyan]ollama pull {model}[/]"
        )
        raise typer.Exit(1)

    # Fuzzy match: model name without tag is also acceptable
    base_model = model.split(":")[0]
    if not any(m == model or m.startswith(base_model + ":") for m in models):
        available = ", ".join(models)
        console.print(
            f"[bold red]❌ Model [cyan]{model}[/] is not installed in Ollama.[/]\n"
            f"   Pull it:   [cyan]ollama pull {model}[/]\n"
            f"   Available: [dim]{available}[/]"
        )
        raise typer.Exit(1)
    log.debug("ollama ok — %d model(s) available, %s found", len(models), model)


_SEVERITY_COLOR = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "green",
    "unknown": "dim",
}

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "unknown"]

# Lazy-loaded config (once per process)
_cfg = None


def _config():
    global _cfg
    if _cfg is None:
        from dockerpulse.config import load_config

        _cfg = load_config()
    return _cfg


def _parse_severities(severity: str | None) -> list[str] | None:
    """Return a normalised list of severity strings, or None if unset."""
    if not severity:
        return None
    return [s.strip().lower() for s in severity.split(",") if s.strip()]


@app.command()
def scan(
    image: str = typer.Argument(..., help="Docker image name (e.g. nginx:latest)"),
    trivy_json_file: str | None = typer.Option(
        None,
        "--trivy-json",
        help="Path to a pre-generated Trivy JSON file. If omitted, Trivy runs automatically.",
    ),
    severity: str | None = typer.Option(
        None,
        "--severity",
        "-s",
        help="Severity levels to show, comma-separated (e.g. critical,high). Default from config.",
    ),
):
    """Scan an image for CVEs and display a summary table."""
    if severity is None:
        severity = _config().severity
    if not trivy_json_file:
        _check_trivy()

    from dockerpulse.core.factory import create_scanner
    from dockerpulse.core.filter import filter_vulnerabilities
    from dockerpulse.core.orchestrator import run_scan

    scanner = create_scanner(trivy_json_file)

    with console.status(f"[bold cyan]Scanning {image}...[/]"):
        try:
            result = run_scan(scanner, image)
        except (RuntimeError, FileNotFoundError) as e:
            console.print(f"[bold red]Error:[/] {e}")
            raise typer.Exit(1)

    all_vulns = result.vulnerabilities
    severities = _parse_severities(severity)
    display_vulns = filter_vulnerabilities(all_vulns, severities=severities)

    if not all_vulns:
        console.print("[bold green]✅ No vulnerabilities found.[/]")
        return

    if not display_vulns:
        console.print(
            f"[bold green]✅ No {severity.upper()} vulnerabilities found.[/]"
            f"  ([dim]{len(all_vulns)} total at other severities[/])"
        )
        return

    table = Table(
        "CVE ID",
        "Package",
        "Installed",
        "Fix",
        "Severity",
        box=box.ROUNDED,
        show_lines=True,
    )
    for v in display_vulns:
        color = _SEVERITY_COLOR.get(v.severity, "white")
        table.add_row(
            v.id,
            v.package,
            v.current_version,
            v.fixed_in or "[dim]N/A[/]",
            f"[{color}]{v.severity.upper()}[/]",
        )

    console.print(table)
    if severities:
        console.print(
            f"\n[bold]Showing:[/] {len(display_vulns)} of {len(all_vulns)} vulnerabilities"
            f" (filter: [cyan]{severity.upper()}[/]) in [cyan]{image}[/]\n"
        )
    else:
        console.print(f"\n[bold]Total:[/] {len(all_vulns)} vulnerabilities in [cyan]{image}[/]\n")


def _id_list(vulns: list, limit: int = 10) -> str:
    """Compact ``CVE (package)`` list for the verification report."""
    shown = ", ".join(f"{v.id} ({v.package})" for v in vulns[:limit])
    extra = len(vulns) - limit
    return f"{shown} … and {extra} more" if extra > 0 else shown


def _verify_patched_image(
    text: str,
    original: "ScanResult",
    severities: list[str] | None,
    fix_only: bool,
    vuln_cap: int,
) -> None:
    """Build the generated Dockerfile, re-scan the result and print what changed."""
    from dockerpulse.adapters.docker import DockerImageBuilder
    from dockerpulse.core.factory import create_scanner
    from dockerpulse.core.verify import extract_dockerfile, run_verify

    dockerfile = extract_dockerfile(text)
    if dockerfile is None:
        console.print(
            "\n[bold red]❌ No Dockerfile found in the model output — nothing to verify.[/]"
        )
        raise typer.Exit(1)

    with console.status("[bold cyan]Building the patched image and re-scanning it...[/]"):
        report = run_verify(
            dockerfile,
            original,
            create_scanner(),
            DockerImageBuilder(),
            severities=severities,
            fix_only=fix_only,
            vuln_cap=vuln_cap,
        )

    console.print("\n[bold]Verification[/] (same filters as the heal above)")
    if report.base_image_error:
        console.print(f"[bold red]❌ {escape(report.base_image_error)}[/]")
        raise typer.Exit(1)
    if report.build_error:
        console.print(
            "[bold red]❌ The generated Dockerfile does not build:[/]\n"
            f"{escape(report.build_error)}"
        )
        raise typer.Exit(1)
    if report.scan_error:
        console.print(
            f"[bold red]❌ The patched image built, but re-scanning it failed:[/] "
            f"{escape(report.scan_error)}"
        )
        raise typer.Exit(1)

    console.print(f"[bold green]✅ Fixed:[/]     {len(report.fixed)}")
    if report.fixed:
        console.print(f"[dim]   {escape(_id_list(report.fixed))}[/]")
    note = (
        f" [dim]({report.not_sent} not sent to the LLM — raise vuln_cap)[/]"
        if report.not_sent
        else ""
    )
    console.print(f"[bold yellow]⚠  Remaining:[/] {len(report.remaining)}{note}")
    if report.remaining:
        console.print(f"[dim]   {escape(_id_list(report.remaining))}[/]")
    if report.introduced:
        console.print(f"[bold red]❌ New:[/]       {len(report.introduced)}")
        console.print(f"[dim]   {escape(_id_list(report.introduced))}[/]")
    else:
        console.print("[bold green]✅ New:[/]       0")


@app.command()
def heal(
    image: str = typer.Argument(..., help="Docker image to scan and remediate"),
    trivy_json_file: str | None = typer.Option(
        None,
        "--trivy-json",
        help="Path to a pre-generated Trivy JSON file. If omitted, Trivy runs automatically.",
    ),
    model: str | None = typer.Option(
        None, "--model", "-m", help="Ollama model. Default from config."
    ),
    severity: str | None = typer.Option(
        None,
        "--severity",
        "-s",
        help="Only remediate these severity levels, comma-separated. Default from config.",
    ),
    fix_only: bool | None = typer.Option(
        None,
        "--fix-only",
        help="Only include vulnerabilities that have a known fix. Default from config.",
    ),
    output: str | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Output format: plan | dockerfile | commands. Default from config.",
    ),
    save: str | None = typer.Option(
        None,
        "--save",
        help="Save the generated output to this file path.",
    ),
    verify: bool = typer.Option(
        False,
        "--verify",
        help=(
            "Build the generated Dockerfile, re-scan the result and report which CVEs "
            "disappeared. Requires --output dockerfile and Docker. The generated RUN "
            "steps are executed in a local build."
        ),
    ),
):
    """Scan an image and stream an AI-powered remediation plan via Ollama.

    Use --output dockerfile to get a patched Dockerfile, or --output commands
    to get shell commands you can run inside the container.
    With --verify the Dockerfile is built and re-scanned to prove what it fixed.
    This command does NOT modify your image.
    """
    cfg = _config()
    if model is None:
        model = cfg.model
    if severity is None:
        severity = cfg.severity
    if fix_only is None:
        fix_only = cfg.fix_only
    if output is None:
        output = cfg.output
    vuln_cap = cfg.vuln_cap

    if verify or not trivy_json_file:
        _check_trivy()
    if cfg.provider_api_key is None:
        _check_ollama(model)

    from collections import Counter

    from dockerpulse.core.factory import create_provider, create_scanner
    from dockerpulse.core.filter import filter_vulnerabilities
    from dockerpulse.core.orchestrator import run_heal_stream, run_scan

    if output not in ("plan", "dockerfile", "commands"):
        console.print("[bold red]Error:[/] --output must be one of: plan, dockerfile, commands")
        raise typer.Exit(1)
    if verify and output != "dockerfile":
        console.print("[bold red]Error:[/] --verify requires --output dockerfile")
        raise typer.Exit(1)
    if verify and not shutil.which("docker"):
        console.print("[bold red]Error:[/] --verify needs Docker to build the patched image")
        raise typer.Exit(1)

    scanner = create_scanner(trivy_json_file)

    with console.status(f"[bold cyan]Scanning {image}...[/]"):
        try:
            result = run_scan(scanner, image)
        except (RuntimeError, FileNotFoundError) as e:
            console.print(f"[bold red]Error:[/] {e}")
            raise typer.Exit(1)

    total = len(result.vulnerabilities)
    if total == 0:
        console.print("[bold green]✅ No vulnerabilities found. Nothing to remediate.[/]")
        return

    # Severity breakdown of the full scan
    counts = Counter(v.severity for v in result.vulnerabilities)
    breakdown = "  ".join(
        f"[{_SEVERITY_COLOR.get(s, 'white')}]{s.upper()}: {n}[/]"
        for s, n in sorted(
            counts.items(),
            key=lambda x: _SEVERITY_ORDER.index(x[0]) if x[0] in _SEVERITY_ORDER else 99,
        )
    )
    console.print(f"\n[bold]Found {total} vulnerabilities:[/]  {breakdown}")

    # Pre-compute filtered list so we can show the count and exit early
    severities = _parse_severities(severity)
    filtered = filter_vulnerabilities(result.vulnerabilities, severities, fix_only)

    # Show active filters + match count
    filter_parts = []
    if severities:
        filter_parts.append(f"severity=[cyan]{severity.upper()}[/]")
    if fix_only:
        filter_parts.append("fix-only=[cyan]yes[/]")
    if filter_parts:
        matched = len(filtered)
        suffix = f"  \u2192  [bold]{matched}[/] of {total} match" if matched != total else ""
        console.print(f"[dim]Filters: {', '.join(filter_parts)}[/]{suffix}")

    if not filtered:
        console.print(
            "[bold yellow]⚠  No vulnerabilities match the current filters.[/]\n"
            "   Try removing [cyan]--fix-only[/] or broadening [cyan]--severity[/]."
        )
        return

    sending = min(len(filtered), vuln_cap)
    cap_note = f" [dim](top {sending} of {len(filtered)})[/]" if len(filtered) > vuln_cap else ""
    console.print(f"[dim]Sending {sending} vulnerabilities to LLM{cap_note}[/]")

    _output_label = {
        "plan": "remediation plan",
        "dockerfile": "Dockerfile",
        "commands": "shell commands",
    }
    console.print(f"\n[bold yellow]🤖 Generating {_output_label[output]} with {model}...[/]\n")

    provider = create_provider(
        model=model,
        api_key=cfg.provider_api_key,
        provider_base_url=cfg.provider_base_url,
        ollama_base_url=cfg.ollama_base_url,
        temperature=cfg.temperature,
    )
    collected: list[str] = []
    try:
        for chunk in run_heal_stream(
            result,
            provider,
            severities=severities,
            fix_only=fix_only,
            output_format=output,
            vuln_cap=vuln_cap,
        ):
            print(chunk, end="", flush=True)
            if save or verify:
                collected.append(chunk)
        print()  # final newline
    except RuntimeError as e:
        console.print(f"\n[bold red]❌ {e}[/]")
        console.print("[dim]Run [cyan]dockerpulse doctor[/] to check your setup.[/]")
        raise typer.Exit(1)
    except Exception as e:
        console.print(f"\n[bold red]❌ Unexpected error:[/] {e}")
        raise typer.Exit(1)

    if save:
        Path(save).write_text("".join(collected), encoding="utf-8")
        console.print(f"\n[bold green]✅ Saved to[/] [cyan]{save}[/]")

    if verify:
        _verify_patched_image("".join(collected), result, severities, fix_only, vuln_cap)


@app.command()
def doctor():
    """Check that all required dependencies are installed and reachable."""
    all_ok = True

    # --- Config ---
    cfg = _config()
    from dockerpulse.config import PROJECT_CONFIG_NAME, USER_CONFIG_PATH

    console.print("[bold]Config files:[/]")
    if not cfg.loaded_files:
        console.print("  [dim]none loaded — using built-in defaults[/]")
        console.print(
            f"  Create [cyan]{USER_CONFIG_PATH}[/] for global defaults, or"
            f" [cyan]./{PROJECT_CONFIG_NAME}[/] for project defaults."
        )
    else:
        for f in cfg.loaded_files:
            console.print(f"  [green]✅[/] {f}")

    console.print("[bold]Active defaults:[/]")
    console.print(f"  model    = [cyan]{cfg.model}[/]")
    console.print(f"  severity = [cyan]{cfg.severity or '(all)'}[/]")
    console.print(f"  fix_only = [cyan]{cfg.fix_only}[/]")
    console.print(f"  output   = [cyan]{cfg.output}[/]")
    console.print(f"  vuln_cap = [cyan]{cfg.vuln_cap}[/]")
    console.print(f"  temp     = [cyan]{cfg.temperature}[/]")
    console.print(f"  port     = [cyan]{cfg.server_port}[/]")
    console.print()

    # --- Trivy ---
    if shutil.which("trivy"):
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

    # --- AI Provider ---
    if cfg.provider_api_key:
        from dockerpulse.adapters.openai import _provider_name

        name = _provider_name(cfg.provider_base_url or "")
        masked_key = cfg.provider_api_key[:6] + "…"
        console.print(f"[green]✅ provider[/] {name}  ({cfg.provider_base_url})")
        console.print(f"   API key:  [dim]{masked_key}[/]")
        console.print(f"   Model:    [cyan]{cfg.model}[/]")
    else:
        # --- Ollama ---
        raw_url = cfg.ollama_base_url
        base_url = raw_url.rstrip("/").removesuffix("/v1")
        try:
            resp = httpx.get(f"{base_url}/api/tags", timeout=3)
            models = [m["name"] for m in resp.json().get("models", [])]
            console.print(f"[green]✅ ollama[/]   running at {base_url}")
            if models:
                console.print(f"   Models: {', '.join(models)}")
            else:
                console.print(
                    "   [yellow]⚠  No models installed[/]  →  ollama pull deepseek-coder:6.7b"
                )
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
def serve(
    transport: str = typer.Option(
        "stdio",
        "--transport",
        "-t",
        help="MCP transport: stdio (Claude Desktop) or sse (HTTP — for containers/remote).",
    ),
    port: int | None = typer.Option(
        None,
        "--port",
        "-p",
        help="Port for --transport sse. Default from config.",
    ),
):
    """Start the DockerPulse MCP server.

    Use --transport stdio (default) with Claude Desktop.
    Use --transport sse to expose an HTTP endpoint for containers or remote clients.
    """
    if port is None:
        port = _config().server_port
    from dockerpulse.mcp.server import mcp

    if transport == "sse":
        console.print(f"[bold green]🚀 DockerPulse MCP server (SSE) → http://0.0.0.0:{port}/sse[/]")
        mcp.settings.host = "0.0.0.0"
        mcp.settings.port = port
        mcp.run(transport="sse")
    elif transport == "stdio":
        # stdio transport uses stdout as the JSON-RPC channel — do NOT write
        # anything to stdout before mcp.run() or the MCP handshake breaks.
        Console(stderr=True).print("[dim]DockerPulse MCP server (stdio) ready[/]")
        mcp.run()
    else:
        console.print(
            f"[bold red]Error:[/] unknown transport '{transport}'."
            " Use [cyan]stdio[/] or [cyan]sse[/]."
        )
        raise typer.Exit(1)


if __name__ == "__main__":
    app()
