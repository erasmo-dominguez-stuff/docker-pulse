"""
Tests for prompt loading system.

Covers built-in loading, custom directory, whitespace handling,
error messaging, and caching.
"""

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _clear_prompt_cache() -> None:
    from dockerpulse.utils.prompts import load_prompt

    load_prompt.cache_clear()
    yield
    load_prompt.cache_clear()


class TestPrompts:
    """load_prompt loads, caches, and validates prompt files."""

    def test_loads_builtin_heal_system_prompt(self) -> None:
        from dockerpulse.utils.prompts import load_prompt

        content = load_prompt("heal_system")

        assert isinstance(content, str)
        assert len(content) > 0
        assert any(
            kw in content.lower() for kw in ["security", "vulnerability", "cve", "container"]
        )

    def test_strips_whitespace(self, tmp_path: Path, monkeypatch) -> None:
        from dockerpulse.utils.prompts import load_prompt

        (tmp_path / "padded.md").write_text("  hello world  \n\n")
        monkeypatch.setenv("DOCKERPULSE_PROMPTS_DIR", str(tmp_path))

        assert load_prompt("padded") == "hello world"

    def test_raises_for_missing_prompt(self) -> None:
        from dockerpulse.utils.prompts import load_prompt

        with pytest.raises(FileNotFoundError, match="does_not_exist"):
            load_prompt("does_not_exist")

    def test_custom_directory(self, tmp_path: Path, monkeypatch) -> None:
        from dockerpulse.utils.prompts import load_prompt

        (tmp_path / "custom.md").write_text("custom content")
        monkeypatch.setenv("DOCKERPULSE_PROMPTS_DIR", str(tmp_path))

        assert load_prompt("custom") == "custom content"

    def test_caching(self) -> None:
        from dockerpulse.utils.prompts import load_prompt

        assert load_prompt("heal_system") is load_prompt("heal_system")
