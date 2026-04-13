"""
Tests for the DockerPulse config loader (src/utils/config.py).

Covers: defaults, user config, project config, env vars, merge priority.
"""

import os
from pathlib import Path
from unittest.mock import patch

from dockerpulse.config import (
    _DEFAULTS,
    DockerPulseConfig,
    _find_project_config,
    _load_toml,
    _merge,
    load_config,
    sample_config,
)

# ===========================================================================
# _merge
# ===========================================================================


class TestMerge:
    def test_shallow_override(self) -> None:
        base = {"a": 1, "b": 2}
        assert _merge(base, {"b": 99}) == {"a": 1, "b": 99}

    def test_nested_merge(self) -> None:
        base = {"defaults": {"model": "a", "severity": None}}
        override = {"defaults": {"model": "b"}}
        result = _merge(base, override)
        assert result["defaults"]["model"] == "b"
        assert result["defaults"]["severity"] is None  # untouched

    def test_original_not_mutated(self) -> None:
        base = {"x": {"y": 1}}
        _merge(base, {"x": {"y": 2}})
        assert base["x"]["y"] == 1


# ===========================================================================
# _load_toml
# ===========================================================================


class TestLoadToml:
    def test_loads_valid_toml(self, tmp_path: Path) -> None:
        f = tmp_path / "cfg.toml"
        f.write_text('[defaults]\nmodel = "llama3.2:1b"\n', encoding="utf-8")
        data = _load_toml(f)
        assert data["defaults"]["model"] == "llama3.2:1b"

    def test_returns_empty_dict_on_missing_file(self, tmp_path: Path) -> None:
        assert _load_toml(tmp_path / "missing.toml") == {}

    def test_returns_empty_dict_on_invalid_toml(self, tmp_path: Path) -> None:
        f = tmp_path / "bad.toml"
        f.write_text("NOT = [valid toml", encoding="utf-8")
        assert _load_toml(f) == {}


# ===========================================================================
# _find_project_config
# ===========================================================================


class TestFindProjectConfig:
    def test_finds_config_in_cwd(self, tmp_path: Path) -> None:
        cfg = tmp_path / ".dockerpulse.toml"
        cfg.write_text("[defaults]\n", encoding="utf-8")
        with patch("dockerpulse.config.Path.cwd", return_value=tmp_path):
            found = _find_project_config()
        assert found == cfg

    def test_returns_none_when_not_found(self, tmp_path: Path) -> None:
        with patch("dockerpulse.config.Path.cwd", return_value=tmp_path):
            assert _find_project_config() is None


# ===========================================================================
# load_config — defaults
# ===========================================================================


class TestLoadConfigDefaults:
    """With no files and no env vars, built-in defaults are returned."""

    def _load_clean(self) -> DockerPulseConfig:
        with (
            patch("dockerpulse.config.USER_CONFIG_PATH", Path("/nonexistent/config.toml")),
            patch("dockerpulse.config._find_project_config", return_value=None),
            patch.dict(os.environ, {}, clear=False),
        ):
            # Clear any DOCKERPULSE_* env vars that might be set in the test env
            env_clean = {k: v for k, v in os.environ.items() if not k.startswith("DOCKERPULSE_")}
            env_clean.pop("OLLAMA_BASE_URL", None)
            with patch.dict(os.environ, env_clean, clear=True):
                return load_config()

    def test_default_model(self) -> None:
        cfg = self._load_clean()
        assert cfg.model == _DEFAULTS["defaults"]["model"]

    def test_default_severity_is_none(self) -> None:
        cfg = self._load_clean()
        assert cfg.severity is None

    def test_default_fix_only_is_false(self) -> None:
        cfg = self._load_clean()
        assert cfg.fix_only is False

    def test_default_output_is_plan(self) -> None:
        cfg = self._load_clean()
        assert cfg.output == "plan"

    def test_default_port(self) -> None:
        cfg = self._load_clean()
        assert cfg.server_port == 8000

    def test_default_vuln_cap(self) -> None:
        cfg = self._load_clean()
        assert cfg.vuln_cap == 10

    def test_no_files_loaded(self) -> None:
        cfg = self._load_clean()
        assert cfg.loaded_files == []


# ===========================================================================
# load_config — user config file
# ===========================================================================


class TestLoadConfigUserFile:
    def test_user_config_overrides_defaults(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "config.toml"
        cfg_file.write_text('[defaults]\nmodel = "llama3.2:1b"\n', encoding="utf-8")

        with (
            patch("dockerpulse.config.USER_CONFIG_PATH", cfg_file),
            patch("dockerpulse.config._find_project_config", return_value=None),
        ):
            cfg = load_config()

        assert cfg.model == "llama3.2:1b"
        assert cfg.loaded_files == [cfg_file]


# ===========================================================================
# load_config — project config overrides user config
# ===========================================================================


class TestLoadConfigProjectOverridesUser:
    def test_project_config_wins_over_user(self, tmp_path: Path) -> None:
        user_file = tmp_path / "user.toml"
        user_file.write_text('[defaults]\nmodel = "user-model"\n', encoding="utf-8")

        proj_file = tmp_path / ".dockerpulse.toml"
        proj_file.write_text('[defaults]\nmodel = "project-model"\n', encoding="utf-8")

        with (
            patch("dockerpulse.config.USER_CONFIG_PATH", user_file),
            patch("dockerpulse.config._find_project_config", return_value=proj_file),
        ):
            cfg = load_config()

        assert cfg.model == "project-model"
        assert len(cfg.loaded_files) == 2

    def test_project_only_overrides_specified_keys(self, tmp_path: Path) -> None:
        user_file = tmp_path / "user.toml"
        user_file.write_text(
            '[defaults]\nmodel = "user-model"\nseverity = "critical"\n', encoding="utf-8"
        )

        proj_file = tmp_path / ".dockerpulse.toml"
        proj_file.write_text('[defaults]\nmodel = "project-model"\n', encoding="utf-8")

        with (
            patch("dockerpulse.config.USER_CONFIG_PATH", user_file),
            patch("dockerpulse.config._find_project_config", return_value=proj_file),
        ):
            cfg = load_config()

        assert cfg.model == "project-model"
        assert cfg.severity == "critical"  # from user, not overridden


# ===========================================================================
# load_config — env vars override everything
# ===========================================================================


class TestLoadConfigEnvVars:
    def test_env_model_overrides_file(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "config.toml"
        cfg_file.write_text('[defaults]\nmodel = "file-model"\n', encoding="utf-8")

        with (
            patch("dockerpulse.config.USER_CONFIG_PATH", cfg_file),
            patch("dockerpulse.config._find_project_config", return_value=None),
            patch.dict(os.environ, {"DOCKERPULSE_MODEL": "env-model"}),
        ):
            cfg = load_config()

        assert cfg.model == "env-model"

    def test_env_severity(self) -> None:
        with (
            patch("dockerpulse.config.USER_CONFIG_PATH", Path("/nonexistent")),
            patch("dockerpulse.config._find_project_config", return_value=None),
            patch.dict(os.environ, {"DOCKERPULSE_SEVERITY": "critical"}),
        ):
            cfg = load_config()
        assert cfg.severity == "critical"

    def test_env_port(self) -> None:
        with (
            patch("dockerpulse.config.USER_CONFIG_PATH", Path("/nonexistent")),
            patch("dockerpulse.config._find_project_config", return_value=None),
            patch.dict(os.environ, {"DOCKERPULSE_PORT": "9090"}),
        ):
            cfg = load_config()
        assert cfg.server_port == 9090

    def test_env_vuln_cap(self) -> None:
        with (
            patch("dockerpulse.config.USER_CONFIG_PATH", Path("/nonexistent")),
            patch("dockerpulse.config._find_project_config", return_value=None),
            patch.dict(os.environ, {"DOCKERPULSE_VULN_CAP": "5"}),
        ):
            cfg = load_config()
        assert cfg.vuln_cap == 5


# ===========================================================================
# sample_config
# ===========================================================================


class TestSampleConfig:
    def test_returns_valid_toml_string(self) -> None:
        text = sample_config()
        assert "[defaults]" in text
        assert "[ollama]" in text
        assert "[server]" in text

    def test_sample_is_parseable(self) -> None:
        """The sample config can be parsed once comments/blank lines are stripped."""
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib  # type: ignore[no-redef]

        text = sample_config()
        # Remove inline comments (simplistic) so tomllib can parse
        lines = [ln.split("#")[0].rstrip() for ln in text.splitlines()]
        clean = "\n".join(lines)
        data = tomllib.loads(clean)
        assert "defaults" in data
