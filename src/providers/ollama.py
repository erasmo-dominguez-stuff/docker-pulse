import os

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
        self._model = model

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        response = self._client.chat.completions.create(
            model=self._model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        )
        return response.choices[0].message.content
