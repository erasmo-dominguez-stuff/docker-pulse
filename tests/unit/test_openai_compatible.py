"""
Tests for OpenAICompatibleProvider adapter (Groq, Cerebras, OpenRouter, etc.).
"""

from unittest.mock import MagicMock, patch

import openai
import pytest

from dockerpulse.adapters.openai import OpenAICompatibleProvider, _provider_name

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _completion(content: str) -> MagicMock:
    resp = MagicMock()
    resp.choices[0].message.content = content
    return resp


def _chunk(content: str | None) -> MagicMock:
    chunk = MagicMock()
    chunk.choices[0].delta.content = content
    return chunk


def _provider(
    model: str = "llama-3.3-70b-versatile",
    base_url: str = "https://api.groq.com/openai/v1",
    api_key: str = "gsk_test",
) -> OpenAICompatibleProvider:
    with patch("dockerpulse.adapters.openai.OpenAI"):
        return OpenAICompatibleProvider(model=model, base_url=base_url, api_key=api_key)


# ===========================================================================
# _provider_name helper
# ===========================================================================


class TestProviderName:
    def test_groq(self) -> None:
        assert _provider_name("https://api.groq.com/openai/v1") == "Groq"

    def test_cerebras(self) -> None:
        assert _provider_name("https://api.cerebras.ai/v1") == "Cerebras"

    def test_openrouter(self) -> None:
        assert _provider_name("https://openrouter.ai/api/v1") == "OpenRouter"

    def test_openai(self) -> None:
        assert _provider_name("https://api.openai.com/v1") == "OpenAI"

    def test_unknown_falls_back_to_hostname(self) -> None:
        assert _provider_name("https://myprovider.example.com/v1") == "myprovider.example.com"


# ===========================================================================
# complete()
# ===========================================================================


class TestComplete:
    def test_returns_content(self) -> None:
        provider = _provider()
        provider._client.chat.completions.create.return_value = _completion("fix: upgrade base")

        result = provider.complete("system", "user")

        assert result == "fix: upgrade base"

    def test_passes_model_and_messages(self) -> None:
        provider = _provider(model="llama-3.3-70b-versatile")
        provider._client.chat.completions.create.return_value = _completion("ok")

        provider.complete("sys", "usr")

        call_kwargs = provider._client.chat.completions.create.call_args[1]
        assert call_kwargs["model"] == "llama-3.3-70b-versatile"
        msgs = call_kwargs["messages"]
        assert msgs[0] == {"role": "system", "content": "sys"}
        assert msgs[1] == {"role": "user", "content": "usr"}


# ===========================================================================
# stream_complete()
# ===========================================================================


class TestStreamComplete:
    def test_yields_chunks(self) -> None:
        provider = _provider()
        provider._client.chat.completions.create.return_value = [
            _chunk("fix"),
            _chunk(" now"),
            _chunk(None),
        ]

        result = list(provider.stream_complete("sys", "usr"))

        assert result == ["fix", " now"]


# ===========================================================================
# Error wrapping
# ===========================================================================


class TestErrorWrapping:
    def test_connection_error(self) -> None:
        provider = _provider()
        provider._client.chat.completions.create.side_effect = openai.APIConnectionError(
            request=MagicMock()
        )

        with pytest.raises(RuntimeError, match="Cannot reach"):
            provider.complete("s", "u")

    def test_auth_error(self) -> None:
        provider = _provider()
        provider._client.chat.completions.create.side_effect = openai.AuthenticationError(
            message="Invalid key", response=MagicMock(), body={}
        )

        with pytest.raises(RuntimeError, match="Invalid API key"):
            provider.complete("s", "u")

    def test_not_found_error(self) -> None:
        provider = _provider()
        provider._client.chat.completions.create.side_effect = openai.NotFoundError(
            message="model not found", response=MagicMock(), body={}
        )

        with pytest.raises(RuntimeError, match="not found"):
            provider.complete("s", "u")

    def test_rate_limit_error(self) -> None:
        provider = _provider()
        provider._client.chat.completions.create.side_effect = openai.RateLimitError(
            message="rate limit", response=MagicMock(), body={}
        )

        with pytest.raises(RuntimeError, match="rate limit"):
            provider.complete("s", "u")


# ===========================================================================
# factory integration
# ===========================================================================


class TestFactory:
    def test_factory_returns_openai_when_api_key_set(self) -> None:
        from dockerpulse.core.factory import create_provider

        with patch("dockerpulse.adapters.openai.OpenAI"):
            provider = create_provider(
                model="llama-3.3-70b-versatile",
                api_key="gsk_test",
                provider_base_url="https://api.groq.com/openai/v1",
            )

        assert isinstance(provider, OpenAICompatibleProvider)

    def test_factory_returns_ollama_when_no_api_key(self) -> None:
        from dockerpulse.adapters.ollama import OllamaProvider
        from dockerpulse.core.factory import create_provider

        with patch("dockerpulse.adapters.ollama.OpenAI"):
            provider = create_provider(model="deepseek-coder:6.7b")

        assert isinstance(provider, OllamaProvider)

    def test_factory_raises_when_api_key_set_but_no_base_url(self) -> None:
        from dockerpulse.core.factory import create_provider

        with pytest.raises(ValueError, match="base_url"):
            create_provider(model="llama", api_key="gsk_test", provider_base_url=None)
