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


def create_provider(
    model: str,
    api_key: str | None = None,
    provider_base_url: str | None = None,
    ollama_base_url: str | None = None,
) -> AIProvider:
    """Return an AIProvider.

    - If *api_key* is set → ``OpenAICompatibleProvider`` (Groq, Cerebras, etc.)
    - Otherwise          → ``OllamaProvider`` (local, no key needed)
    """
    if api_key:
        from src.adapters.openai_compatible import OpenAICompatibleProvider

        if not provider_base_url:
            raise ValueError(
                "provider_base_url is required when api_key is set.\n"
                '  Add [provider] base_url = "https://api.groq.com/openai/v1" to your config.'
            )
        return OpenAICompatibleProvider(
            model=model,
            base_url=provider_base_url,
            api_key=api_key,
        )
    return OllamaProvider(model=model, base_url=ollama_base_url)
