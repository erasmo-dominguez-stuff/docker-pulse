import pytest

from src.providers.base import AIProvider


class DummyProvider(AIProvider):
    def complete(self, system_prompt: str, user_prompt: str) -> str:
        return f"{system_prompt}::{user_prompt}"


def test_ai_provider_cannot_be_instantiated_directly() -> None:
    with pytest.raises(TypeError):
        AIProvider()


def test_ai_provider_subclass_implements_complete() -> None:
    provider = DummyProvider()

    assert provider.complete("system", "user") == "system::user"
