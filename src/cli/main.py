import typer
from src.core.orchestrator import run_optimization

app = typer.Typer(help="DockerPulse: AI-powered Container SRE")

@app.command()
def analyze(image: str = typer.Argument(..., help="Path to Dockerfile or Image name")):
    typer.echo(f"🚀 Pulse check started for: {image}")
    # run_optimization(image)

if __name__ == "__main__":
    app()
