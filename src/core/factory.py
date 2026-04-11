"""Factory: create scanner and provider instances from configuration."""

from src.adapters.json_file_scanner import JsonFileScanner
from src.adapters.ollama import OllamaProvider
from src.adapters.trivy_scanner import TrivyScanner
from src.ports.ai_provider import AIProvider
from src.ports.scanner import Scanner


def create_scanner(trivy_json_file: str | None = None) -> Scanner:
    """Return a Scanner adapter based on the input.

    If *trivy_json_file* is given, returns a ``JsonFileScanner`` that reads
    from disk. Otherwise returns a ``TrivyScanner`` that invokes the Trivy
    binary (or Docker fallback).
    """
    if trivy_json_file:
        return JsonFileScanner(trivy_json_file)
    return TrivyScanner()


def create_provider(model: str = "deepseek-coder:6.7b") -> AIProvider:
    """Return an AIProvider adapter.

    Today only Ollama; tomorrow: read ``DOCKERPULSE_LLM`` env var to
    select OpenAI, Anthropic, etc.
    """
    return OllamaProvider(model=model)
