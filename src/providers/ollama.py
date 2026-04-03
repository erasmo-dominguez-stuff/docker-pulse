import os
from collections.abc import Iterator

import openai
from openai import OpenAI

from src.providers.base import AIProvider


class OllamaProvider(AIProvider):
    def __init__(
        self,
        model: str = "deepseek-coder:6.7b",
        base_url: str | None = None,
    ) -> None:
        self._base_url = base_url or os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
        self._client = OpenAI(api_key="ollama", base_url=self._base_url)
        self.model = model

    def _host(self) -> str:
        return self._base_url.rstrip("/").removesuffix("/v1")

    def _wrap(self, exc: Exception) -> RuntimeError:
        if isinstance(exc, openai.APIConnectionError):
            return RuntimeError(
                f"Cannot reach Ollama at {self._host()}\n"
                "  Is it running?  →  ollama serve"
            )
        if isinstance(exc, openai.NotFoundError):
            return RuntimeError(
                f"Model '{self.model}' is not installed.\n"
                f"  Pull it first:  →  ollama pull {self.model}\n"
                "  See available models:  →  ollama list"
            )
        return RuntimeError(str(exc))

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        try:
            response = self._client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            )
            return response.choices[0].message.content
        except (openai.APIConnectionError, openai.NotFoundError) as e:
            raise self._wrap(e) from e

    def stream_complete(self, system_prompt: str, user_prompt: str) -> Iterator[str]:
        try:
            stream = self._client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                stream=True,
            )
            for chunk in stream:
                delta = chunk.choices[0].delta.content
                if delta:
                    yield delta
        except (openai.APIConnectionError, openai.NotFoundError) as e:
            raise self._wrap(e) from e
