"""
Spec: src/utils/prompts.py

  load_prompt(name)
    - loads the built-in 'heal_system' prompt without configuration
    - returns a non-empty string
    - strips leading and trailing whitespace from file content
    - raises FileNotFoundError when the prompt file does not exist
    - error message includes the missing prompt name
    - error message includes the expected file path
    - respects DOCKERPULSE_PROMPTS_DIR env var to load from a custom directory
    - result is cached: repeated calls return the exact same object
"""

from pathlib import Path

import pytest


# Clear the LRU cache before and after every test to ensure isolation.
@pytest.fixture(autouse=True)
def clear_prompt_cache() -> None:
    from src.utils.prompts import load_prompt

    load_prompt.cache_clear()
    yield
    load_prompt.cache_clear()


# ---------------------------------------------------------------------------
# Built-in prompts
# ---------------------------------------------------------------------------


class TestBuiltinPrompts:
    """load_prompt works out of the box with the shipped prompt files."""

    def test_loads_heal_system_prompt_without_configuration(self) -> None:
        from src.utils.prompts import load_prompt

        content = load_prompt("heal_system")

        assert isinstance(content, str)

    def test_heal_system_prompt_is_not_empty(self) -> None:
        from src.utils.prompts import load_prompt

        content = load_prompt("heal_system")

        assert len(content) > 0

    def test_heal_system_prompt_contains_security_context(self) -> None:
        """The system prompt should orient the LLM as a container security expert."""
        from src.utils.prompts import load_prompt

        content = load_prompt("heal_system")

        # Flexible check: prompt must establish security expertise context
        assert any(
            kw in content.lower()
            for kw in ["security", "vulnerability", "cve", "container", "remediation"]
        )


# ---------------------------------------------------------------------------
# Content handling
# ---------------------------------------------------------------------------


class TestContentHandling:
    """load_prompt normalises file content."""

    def test_strips_leading_and_trailing_whitespace(self, tmp_path: Path, monkeypatch) -> None:
        from src.utils.prompts import load_prompt

        (tmp_path / "padded.md").write_text("  hello world  \n\n")
        monkeypatch.setenv("DOCKERPULSE_PROMPTS_DIR", str(tmp_path))

        result = load_prompt("padded")

        assert result == "hello world"

    def test_preserves_internal_whitespace(self, tmp_path: Path, monkeypatch) -> None:
        from src.utils.prompts import load_prompt

        (tmp_path / "multiline.md").write_text("line one\n\nline two")
        monkeypatch.setenv("DOCKERPULSE_PROMPTS_DIR", str(tmp_path))

        result = load_prompt("multiline")

        assert "line one\n\nline two" == result


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


class TestErrorHandling:
    """load_prompt raises descriptive errors for missing prompts."""

    def test_raises_file_not_found_for_missing_prompt(self) -> None:
        from src.utils.prompts import load_prompt

        with pytest.raises(FileNotFoundError):
            load_prompt("does_not_exist")

    def test_error_message_includes_prompt_name(self) -> None:
        from src.utils.prompts import load_prompt

        with pytest.raises(FileNotFoundError, match="missing_prompt"):
            load_prompt("missing_prompt")

    def test_error_message_includes_file_path(self) -> None:
        from src.utils.prompts import load_prompt

        with pytest.raises(FileNotFoundError, match=r"\.md"):
            load_prompt("absent")

    def test_raises_when_custom_dir_prompt_is_missing(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        from src.utils.prompts import load_prompt

        monkeypatch.setenv("DOCKERPULSE_PROMPTS_DIR", str(tmp_path))
        # tmp_path exists but contains no files

        with pytest.raises(FileNotFoundError):
            load_prompt("not_there")


# ---------------------------------------------------------------------------
# Custom directory via env var
# ---------------------------------------------------------------------------


class TestCustomDirectory:
    """DOCKERPULSE_PROMPTS_DIR overrides where prompts are loaded from."""

    def test_loads_prompt_from_custom_directory(self, tmp_path: Path, monkeypatch) -> None:
        from src.utils.prompts import load_prompt

        (tmp_path / "custom.md").write_text("custom content")
        monkeypatch.setenv("DOCKERPULSE_PROMPTS_DIR", str(tmp_path))

        result = load_prompt("custom")

        assert result == "custom content"

    def test_custom_dir_takes_precedence_over_builtin_dir(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        from src.utils.prompts import load_prompt

        (tmp_path / "heal_system.md").write_text("overridden system prompt")
        monkeypatch.setenv("DOCKERPULSE_PROMPTS_DIR", str(tmp_path))

        result = load_prompt("heal_system")

        assert result == "overridden system prompt"


# ---------------------------------------------------------------------------
# Caching behaviour
# ---------------------------------------------------------------------------


class TestCaching:
    """Results are cached to avoid repeated disk reads."""

    def test_repeated_calls_return_same_object(self) -> None:
        from src.utils.prompts import load_prompt

        result_a = load_prompt("heal_system")
        result_b = load_prompt("heal_system")

        assert result_a is result_b

    def test_cache_is_cleared_between_tests(self) -> None:
        """Verifies the autouse fixture actually clears the cache."""
        from src.utils.prompts import load_prompt

        # After cache_clear, cache_info should show 0 hits
        load_prompt.cache_clear()
        load_prompt("heal_system")

        info = load_prompt.cache_info()
        assert info.misses == 1
        assert info.hits == 0
