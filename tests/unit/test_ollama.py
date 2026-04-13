"""
Tests for OllamaProvider adapter.

Covers initialisation, complete(), stream_complete(), and error wrapping.
"""

from unittest.mock import MagicMock, patch

import openai
import pytest

from dockerpulse.adapters.ollama import OllamaProvider

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _completion(content: str) -> MagicMock:
    resp = MagicMock()
    resp.choices[0].message.content = content
    return resp


def _chunk(content: str | None) -> MagicMock:
    c = MagicMock()
    c.choices[0].delta.content = content
    return c


def _provider(mock_client: MagicMock | None = None, **kwargs) -> OllamaProvider:
    client = mock_client or MagicMock()
    with patch("dockerpulse.adapters.ollama.OpenAI", return_value=client):
        return OllamaProvider(**kwargs)


# ---------------------------------------------------------------------------
# Initialisation
# ---------------------------------------------------------------------------


class TestInit:
    """OllamaProvider is configured via constructor args and env vars."""

    def test_default_model(self) -> None:
        assert _provider().model == "deepseek-coder:6.7b"

    def test_custom_model(self) -> None:
        assert _provider(model="llama3:latest").model == "llama3:latest"

    def test_default_base_url(self) -> None:
        with patch("dockerpulse.adapters.ollama.OpenAI") as mock_openai:
            OllamaProvider()

        assert "localhost:11434" in mock_openai.call_args[1].get("base_url", "")

    def test_env_var_overrides_base_url(self, monkeypatch) -> None:
        monkeypatch.setenv("OLLAMA_BASE_URL", "http://my-server:9999/v1")

        with patch("dockerpulse.adapters.ollama.OpenAI") as mock_openai:
            OllamaProvider()

        assert mock_openai.call_args[1].get("base_url") == "http://my-server:9999/v1"

    def test_explicit_base_url_takes_precedence(self, monkeypatch) -> None:
        monkeypatch.setenv("OLLAMA_BASE_URL", "http://ignored/v1")

        with patch("dockerpulse.adapters.ollama.OpenAI") as mock_openai:
            OllamaProvider(base_url="http://explicit:1234/v1")

        assert mock_openai.call_args[1].get("base_url") == "http://explicit:1234/v1"


# ---------------------------------------------------------------------------
# complete()
# ---------------------------------------------------------------------------


class TestComplete:
    """complete() makes a blocking chat completion call."""

    def test_returns_content(self) -> None:
        client = MagicMock()
        client.chat.completions.create.return_value = _completion("Upgrade base image.")

        assert _provider(client, model="m").complete("sys", "usr") == "Upgrade base image."

    def test_sends_system_and_user_messages(self) -> None:
        client = MagicMock()
        client.chat.completions.create.return_value = _completion("ok")
        _provider(client, model="m").complete("MY_SYS", "MY_USR")

        messages = client.chat.completions.create.call_args[1]["messages"]
        assert messages[0] == {"role": "system", "content": "MY_SYS"}
        assert messages[1] == {"role": "user", "content": "MY_USR"}

    def test_passes_model_name(self) -> None:
        client = MagicMock()
        client.chat.completions.create.return_value = _completion("ok")
        _provider(client, model="test-model").complete("sys", "usr")

        assert client.chat.completions.create.call_args[1]["model"] == "test-model"


# ---------------------------------------------------------------------------
# stream_complete()
# ---------------------------------------------------------------------------


class TestStreamComplete:
    """stream_complete() yields non-empty delta tokens."""

    def test_yields_tokens(self) -> None:
        client = MagicMock()
        client.chat.completions.create.return_value = iter([_chunk("Hello"), _chunk(" world")])

        result = list(_provider(client, model="m").stream_complete("sys", "usr"))
        assert result == ["Hello", " world"]

    def test_skips_none_deltas(self) -> None:
        client = MagicMock()
        client.chat.completions.create.return_value = iter(
            [_chunk("Hello"), _chunk(None), _chunk(" world")]
        )

        result = list(_provider(client, model="m").stream_complete("sys", "usr"))
        assert result == ["Hello", " world"]

    def test_passes_stream_true(self) -> None:
        client = MagicMock()
        client.chat.completions.create.return_value = iter([])
        list(_provider(client, model="m").stream_complete("sys", "usr"))

        assert client.chat.completions.create.call_args[1]["stream"] is True


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


class TestErrors:
    """OpenAI SDK errors are wrapped as RuntimeError with actionable messages."""

    def test_connection_error_in_complete(self) -> None:
        client = MagicMock()
        client.chat.completions.create.side_effect = openai.APIConnectionError(request=MagicMock())

        with pytest.raises(RuntimeError, match="ollama serve"):
            _provider(client).complete("sys", "usr")

    def test_not_found_error_in_complete(self) -> None:
        client = MagicMock()
        client.chat.completions.create.side_effect = openai.NotFoundError(
            message="not found", response=MagicMock(), body={}
        )

        with pytest.raises(RuntimeError, match="ollama pull mymodel"):
            _provider(client, model="mymodel").complete("sys", "usr")

    def test_connection_error_in_stream(self) -> None:
        client = MagicMock()
        client.chat.completions.create.side_effect = openai.APIConnectionError(request=MagicMock())

        with pytest.raises(RuntimeError, match="ollama serve"):
            list(_provider(client).stream_complete("sys", "usr"))

    def test_not_found_error_in_stream(self) -> None:
        client = MagicMock()
        client.chat.completions.create.side_effect = openai.NotFoundError(
            message="not found", response=MagicMock(), body={}
        )

        with pytest.raises(RuntimeError, match="ollama pull mymodel"):
            list(_provider(client, model="mymodel").stream_complete("sys", "usr"))

    def test_connection_error_includes_host(self) -> None:
        client = MagicMock()
        client.chat.completions.create.side_effect = openai.APIConnectionError(request=MagicMock())

        with patch("dockerpulse.adapters.ollama.OpenAI", return_value=client):
            provider = OllamaProvider(base_url="http://myhost:1234/v1")

        with pytest.raises(RuntimeError, match="myhost:1234"):
            provider.complete("sys", "usr")
