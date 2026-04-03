import os
from collections.abc import Iterator

from openai import OpenAI

from src.providers.base import AIProvider


class OllamaProvider(AIProvider):
    def __init__(
        self,
        model: str = "deepseek-coder:6.7b",
        base_url: str | None = None,
    ) -> None:
        resolved_url = base_url or os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
        self._client = OpenAI(api_key="ollama", base_url=resolved_url)
        self.model = model

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        response = self._client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        )
        return response.choices[0].message.content

    def stream_complete(self, system_prompt: str, user_prompt: str) -> Iterator[str]:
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
