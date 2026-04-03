"""
Spec: src/providers/ollama.py

  OllamaProvider.__init__
    - default model is 'deepseek-coder:6.7b'
    - default base URL points to localhost:11434/v1
    - OLLAMA_BASE_URL env var overrides the base URL
    - model is stored as a public attribute
    - accepts a custom base_url argument directly

  OllamaProvider.complete(system_prompt, user_prompt)
    - sends a chat completion request with system + user messages
    - returns the message content from the first choice
    - passes the model name to the API call

  OllamaProvider.stream_complete(system_prompt, user_prompt)
    - streams tokens and yields each non-empty delta
    - skips chunks where delta content is None
    - skips chunks where delta content is an empty string
    - passes stream=True to the API call
"""

from unittest.mock import MagicMock, patch

# ---------------------------------------------------------------------------
# Helpers: build mock OpenAI client
# ---------------------------------------------------------------------------


def _make_mock_client() -> MagicMock:
    return MagicMock()


def _make_completion_response(content: str) -> MagicMock:
    resp = MagicMock()
    resp.choices[0].message.content = content
    return resp


def _make_stream_chunk(content: str | None) -> MagicMock:
    chunk = MagicMock()
    chunk.choices[0].delta.content = content
    return chunk


# ---------------------------------------------------------------------------
# Initialisation
# ---------------------------------------------------------------------------


class TestInit:
    """OllamaProvider is configured via constructor args and env vars."""

    def test_default_model_is_deepseek_coder(self) -> None:
        with patch("src.providers.ollama.OpenAI"):
            from src.providers.ollama import OllamaProvider

            provider = OllamaProvider()

        assert provider.model == "deepseek-coder:6.7b"

    def test_custom_model_is_stored(self) -> None:
        with patch("src.providers.ollama.OpenAI"):
            from src.providers.ollama import OllamaProvider

            provider = OllamaProvider(model="llama3:latest")

        assert provider.model == "llama3:latest"

    def test_model_is_public_attribute(self) -> None:
        with patch("src.providers.ollama.OpenAI"):
            from src.providers.ollama import OllamaProvider

            provider = OllamaProvider()

        # model must be accessible without name-mangling
        assert hasattr(provider, "model")
        assert not hasattr(provider, "_model")

    def test_default_base_url_points_to_localhost(self) -> None:
        with patch("src.providers.ollama.OpenAI") as mock_openai:
            from src.providers.ollama import OllamaProvider

            OllamaProvider()

        _, kwargs = mock_openai.call_args
        assert "localhost:11434" in kwargs.get("base_url", "")

    def test_ollama_base_url_env_var_overrides_default(self, monkeypatch) -> None:
        monkeypatch.setenv("OLLAMA_BASE_URL", "http://my-server:9999/v1")

        # OllamaProvider reads os.getenv() at instantiation time, so setting
        # the env var before constructing the instance is sufficient.
        with patch("src.providers.ollama.OpenAI") as mock_openai:
            from src.providers.ollama import OllamaProvider

            OllamaProvider()

        _, kwargs = mock_openai.call_args
        assert kwargs.get("base_url") == "http://my-server:9999/v1"

    def test_explicit_base_url_arg_takes_precedence(self, monkeypatch) -> None:
        monkeypatch.setenv("OLLAMA_BASE_URL", "http://should-not-be-used/v1")

        with patch("src.providers.ollama.OpenAI") as mock_openai:
            from src.providers.ollama import OllamaProvider

            OllamaProvider(base_url="http://explicit:1234/v1")

        _, kwargs = mock_openai.call_args
        assert kwargs.get("base_url") == "http://explicit:1234/v1"


# ---------------------------------------------------------------------------
# complete()
# ---------------------------------------------------------------------------


class TestComplete:
    """complete() makes a blocking chat completion call."""

    def _make_provider(self, mock_client: MagicMock):
        with patch("src.providers.ollama.OpenAI", return_value=mock_client):
            from src.providers.ollama import OllamaProvider

            return OllamaProvider(model="test-model")

    def test_returns_message_content(self) -> None:
        client = _make_mock_client()
        client.chat.completions.create.return_value = _make_completion_response(
            "Upgrade to python:3.12-slim."
        )
        provider = self._make_provider(client)

        result = provider.complete("system", "user")

        assert result == "Upgrade to python:3.12-slim."

    def test_sends_system_message(self) -> None:
        client = _make_mock_client()
        client.chat.completions.create.return_value = _make_completion_response("ok")
        provider = self._make_provider(client)

        provider.complete("MY_SYSTEM", "user_msg")

        _, kwargs = client.chat.completions.create.call_args
        messages = kwargs.get("messages", [])
        system_messages = [m for m in messages if m["role"] == "system"]
        assert len(system_messages) == 1
        assert system_messages[0]["content"] == "MY_SYSTEM"

    def test_sends_user_message(self) -> None:
        client = _make_mock_client()
        client.chat.completions.create.return_value = _make_completion_response("ok")
        provider = self._make_provider(client)

        provider.complete("sys", "MY_USER_PROMPT")

        _, kwargs = client.chat.completions.create.call_args
        messages = kwargs.get("messages", [])
        user_messages = [m for m in messages if m["role"] == "user"]
        assert len(user_messages) == 1
        assert user_messages[0]["content"] == "MY_USER_PROMPT"

    def test_passes_model_name_to_api(self) -> None:
        client = _make_mock_client()
        client.chat.completions.create.return_value = _make_completion_response("ok")
        provider = self._make_provider(client)

        provider.complete("sys", "user")

        _, kwargs = client.chat.completions.create.call_args
        assert kwargs.get("model") == "test-model"


# ---------------------------------------------------------------------------
# stream_complete()
# ---------------------------------------------------------------------------


class TestStreamComplete:
    """stream_complete() yields non-empty delta tokens from the stream."""

    def _make_provider(self, mock_client: MagicMock):
        with patch("src.providers.ollama.OpenAI", return_value=mock_client):
            from src.providers.ollama import OllamaProvider

            return OllamaProvider(model="test-model")

    def test_yields_non_empty_delta_tokens(self) -> None:
        client = _make_mock_client()
        chunks = [
            _make_stream_chunk("Hello"),
            _make_stream_chunk(" world"),
            _make_stream_chunk("!"),
        ]
        client.chat.completions.create.return_value = iter(chunks)
        provider = self._make_provider(client)

        result = list(provider.stream_complete("sys", "user"))

        assert result == ["Hello", " world", "!"]

    def test_skips_chunks_with_none_delta(self) -> None:
        client = _make_mock_client()
        chunks = [
            _make_stream_chunk("Hello"),
            _make_stream_chunk(None),  # must be skipped
            _make_stream_chunk(" world"),
        ]
        client.chat.completions.create.return_value = iter(chunks)
        provider = self._make_provider(client)

        result = list(provider.stream_complete("sys", "user"))

        assert result == ["Hello", " world"]

    def test_skips_chunks_with_empty_string_delta(self) -> None:
        client = _make_mock_client()
        chunks = [
            _make_stream_chunk("token"),
            _make_stream_chunk(""),  # must be skipped
        ]
        client.chat.completions.create.return_value = iter(chunks)
        provider = self._make_provider(client)

        result = list(provider.stream_complete("sys", "user"))

        assert result == ["token"]

    def test_passes_stream_true_to_api(self) -> None:
        client = _make_mock_client()
        client.chat.completions.create.return_value = iter([])
        provider = self._make_provider(client)

        list(provider.stream_complete("sys", "user"))

        _, kwargs = client.chat.completions.create.call_args
        assert kwargs.get("stream") is True

    def test_result_is_an_iterator(self) -> None:
        client = _make_mock_client()
        client.chat.completions.create.return_value = iter([_make_stream_chunk("x")])
        provider = self._make_provider(client)

        result = provider.stream_complete("sys", "user")

        assert hasattr(result, "__iter__")

    def test_default_stream_complete_in_base_class_yields_complete_result(self) -> None:
        """AIProvider.stream_complete default yields complete() in one chunk."""
        from src.providers.base import AIProvider

        class MinimalProvider(AIProvider):
            def complete(self, system_prompt: str, user_prompt: str) -> str:
                return "full response"

        provider = MinimalProvider()
        chunks = list(provider.stream_complete("sys", "user"))

        assert chunks == ["full response"]


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


class TestErrorHandling:
    """APIConnectionError and NotFoundError are wrapped as RuntimeError."""

    def _make_provider(self, mock_client: MagicMock):
        with patch("src.providers.ollama.OpenAI", return_value=mock_client):
            from src.providers.ollama import OllamaProvider

            return OllamaProvider(model="mymodel")

    def test_complete_wraps_connection_error(self) -> None:
        import openai
        import pytest

        client = _make_mock_client()
        client.chat.completions.create.side_effect = openai.APIConnectionError(
            request=MagicMock()
        )
        provider = self._make_provider(client)

        with pytest.raises(RuntimeError, match="ollama serve"):
            provider.complete("sys", "user")

    def test_complete_wraps_not_found_error(self) -> None:
        import openai
        import pytest

        client = _make_mock_client()
        client.chat.completions.create.side_effect = openai.NotFoundError(
            message="model not found", response=MagicMock(), body={}
        )
        provider = self._make_provider(client)

        with pytest.raises(RuntimeError, match="ollama pull mymodel"):
            provider.complete("sys", "user")

    def test_stream_complete_wraps_connection_error(self) -> None:
        import openai
        import pytest

        client = _make_mock_client()
        client.chat.completions.create.side_effect = openai.APIConnectionError(
            request=MagicMock()
        )
        provider = self._make_provider(client)

        with pytest.raises(RuntimeError, match="ollama serve"):
            list(provider.stream_complete("sys", "user"))

    def test_stream_complete_wraps_not_found_error(self) -> None:
        import openai
        import pytest

        client = _make_mock_client()
        client.chat.completions.create.side_effect = openai.NotFoundError(
            message="model not found", response=MagicMock(), body={}
        )
        provider = self._make_provider(client)

        with pytest.raises(RuntimeError, match="ollama pull mymodel"):
            list(provider.stream_complete("sys", "user"))

    def test_connection_error_message_includes_host(self) -> None:
        import openai
        import pytest

        client = _make_mock_client()
        client.chat.completions.create.side_effect = openai.APIConnectionError(
            request=MagicMock()
        )

        with patch("src.providers.ollama.OpenAI", return_value=client):
            from src.providers.ollama import OllamaProvider

            provider = OllamaProvider(base_url="http://myhost:1234/v1")

        with pytest.raises(RuntimeError, match="myhost:1234"):
            provider.complete("sys", "user")

