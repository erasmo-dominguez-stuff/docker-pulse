import os
import time
from collections.abc import Iterator

import openai
from openai import OpenAI

from dockerpulse.ports.ai_provider import AIProvider
from dockerpulse.utils.trace import get_logger

_log = get_logger("ollama")


class OllamaProvider(AIProvider):
    def __init__(
        self,
        model: str = "deepseek-coder:6.7b",
        base_url: str | None = None,
        temperature: float | None = None,
    ) -> None:
        self._base_url = base_url or os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
        self._client = OpenAI(api_key="ollama", base_url=self._base_url)
        self.model = model
        self.temperature = temperature

    def _sampling(self) -> dict[str, float]:
        """Sampling kwargs for the request; empty when temperature is unset."""
        return {} if self.temperature is None else {"temperature": self.temperature}

    def _host(self) -> str:
        return self._base_url.rstrip("/").removesuffix("/v1")

    def _wrap(self, exc: Exception) -> RuntimeError:
        if isinstance(exc, openai.APIConnectionError):
            return RuntimeError(
                f"Cannot reach Ollama at {self._host()}\n  Is it running?  →  ollama serve"
            )
        if isinstance(exc, openai.NotFoundError):
            return RuntimeError(
                f"Model '{self.model}' is not installed.\n"
                f"  Pull it first:  →  ollama pull {self.model}\n"
                "  See available models:  →  ollama list"
            )
        # Ollama returns 500 with 'signal: killed' when the runner is OOM-killed
        msg = str(exc)
        if "signal: killed" in msg or "llama runner process has terminated" in msg:
            return RuntimeError(
                f"Ollama ran out of memory running '{self.model}'.\n\n"
                "  Options:\n"
                f"  1. Use a smaller model:   dockerpulse heal ... --model llama3.2:1b\n"
                f"  2. Free RAM and retry.\n"
                f"  3. Quantised variant:     ollama pull {self.model}-q4_0"
            )
        return RuntimeError(msg)

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        _log.debug(
            "complete: model=%s sys=%d chars user=%d chars",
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
            _log.debug("complete: done in %.1fs", time.monotonic() - t0)
            return response.choices[0].message.content
        except (openai.APIConnectionError, openai.NotFoundError, openai.InternalServerError) as e:
            raise self._wrap(e) from e

    def stream_complete(self, system_prompt: str, user_prompt: str) -> Iterator[str]:
        _log.debug(
            "stream: model=%s sys=%d chars user=%d chars",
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
        except (openai.APIConnectionError, openai.NotFoundError, openai.InternalServerError) as e:
            raise self._wrap(e) from e
