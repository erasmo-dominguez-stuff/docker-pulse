"""Adapter for any OpenAI-compatible external API (Groq, Cerebras, OpenRouter, etc.)."""

import time
from collections.abc import Iterator

import openai
from openai import OpenAI

from dockerpulse.ports.ai_provider import AIProvider
from dockerpulse.utils.trace import get_logger

_log = get_logger("provider")

# Well-known provider names derived from base_url (used in error messages)
_PROVIDER_HINTS: dict[str, str] = {
    "groq.com": "Groq",
    "cerebras.ai": "Cerebras",
    "openrouter.ai": "OpenRouter",
    "openai.com": "OpenAI",
    "together.xyz": "Together AI",
    "mistral.ai": "Mistral",
}


def _provider_name(base_url: str) -> str:
    for fragment, name in _PROVIDER_HINTS.items():
        if fragment in base_url:
            return name
    return base_url.split("//")[-1].split("/")[0]  # hostname fallback


class OpenAICompatibleProvider(AIProvider):
    """Calls any OpenAI-compatible REST API with a real API key.

    Works with Groq, Cerebras, OpenRouter, Together AI, etc.

    Example config::

        [provider]
        base_url = "https://api.groq.com/openai/v1"
        api_key  = "gsk_..."     # or env var DOCKERPULSE_API_KEY

        [defaults]
        model = "llama-3.3-70b-versatile"
    """

    def __init__(
        self,
        model: str,
        base_url: str,
        api_key: str,
        temperature: float | None = None,
    ) -> None:
        self._base_url = base_url
        self._name = _provider_name(base_url)
        self._client = OpenAI(api_key=api_key, base_url=base_url)
        self.model = model
        self.temperature = temperature

    def _sampling(self) -> dict[str, float]:
        """Sampling kwargs for the request; empty when temperature is unset."""
        return {} if self.temperature is None else {"temperature": self.temperature}

    def _wrap(self, exc: Exception) -> RuntimeError:
        if isinstance(exc, openai.APIConnectionError):
            return RuntimeError(
                f"Cannot reach {self._name} at {self._base_url}\n"
                "  Check your internet connection or the provider status page."
            )
        if isinstance(exc, openai.AuthenticationError):
            return RuntimeError(
                f"Invalid API key for {self._name}.\n"
                "  Check DOCKERPULSE_API_KEY or [provider] api_key in your config."
            )
        if isinstance(exc, openai.NotFoundError):
            return RuntimeError(
                f"Model '{self.model}' not found on {self._name}.\n"
                "  Check the model name — e.g. for Groq: llama-3.3-70b-versatile"
            )
        if isinstance(exc, openai.RateLimitError):
            return RuntimeError(
                f"{self._name} rate limit reached.\n"
                "  Wait a moment and retry, or reduce --vuln-cap to send fewer tokens."
            )
        return RuntimeError(str(exc))

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        _log.debug(
            "complete: provider=%s model=%s sys=%d chars user=%d chars",
            self._name,
            self.model,
            len(system_prompt),
            len(user_prompt),
        )
        try:
            t0 = time.monotonic()
            response = self._client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                **self._sampling(),
            )
            _log.debug(
                "complete: %s done in %.1fs",
                self._name,
                time.monotonic() - t0,
            )
            return response.choices[0].message.content
        except (
            openai.APIConnectionError,
            openai.AuthenticationError,
            openai.NotFoundError,
            openai.RateLimitError,
        ) as e:
            raise self._wrap(e) from e

    def stream_complete(self, system_prompt: str, user_prompt: str) -> Iterator[str]:
        _log.debug(
            "stream: provider=%s model=%s sys=%d chars user=%d chars",
            self._name,
            self.model,
            len(system_prompt),
            len(user_prompt),
        )
        try:
            stream = self._client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                stream=True,
                **self._sampling(),
            )
            for chunk in stream:
                delta = chunk.choices[0].delta.content
                if delta:
                    yield delta
        except (
            openai.APIConnectionError,
            openai.AuthenticationError,
            openai.NotFoundError,
            openai.RateLimitError,
        ) as e:
            raise self._wrap(e) from e
