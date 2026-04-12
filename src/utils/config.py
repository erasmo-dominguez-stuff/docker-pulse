"""DockerPulse configuration loader.

Priority (highest → lowest):
  1. CLI flags
  2. Environment variables  (DOCKERPULSE_*)
  3. Project config         (.dockerpulse.toml  in CWD)
  4. User config            (~/.config/dockerpulse/config.toml)
  5. Built-in defaults

The two TOML files are merged: project keys override user keys.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

_DEFAULTS: dict = {
    "defaults": {
        "model": "deepseek-coder:6.7b",
        "severity": None,
        "fix_only": False,
        "output": "plan",
    },
    "ollama": {
        "base_url": "http://localhost:11434/v1",
    },
    "server": {
        "port": 8000,
    },
}

# ---------------------------------------------------------------------------
# Config paths
# ---------------------------------------------------------------------------

USER_CONFIG_PATH = Path.home() / ".config" / "dockerpulse" / "config.toml"
PROJECT_CONFIG_NAME = ".dockerpulse.toml"


def _find_project_config() -> Path | None:
    """Walk up from CWD looking for .dockerpulse.toml."""
    current = Path.cwd()
    for directory in [current, *current.parents]:
        candidate = directory / PROJECT_CONFIG_NAME
        if candidate.is_file():
            return candidate
    return None


# ---------------------------------------------------------------------------
# TOML parsing (stdlib tomllib ≥ 3.11, else fallback to tomli)
# ---------------------------------------------------------------------------


def _load_toml(path: Path) -> dict:
    try:
        import tomllib  # Python 3.11+
    except ImportError:
        try:
            import tomli as tomllib  # type: ignore[no-redef]
        except ImportError:
            return {}
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# Deep merge
# ---------------------------------------------------------------------------


def _merge(base: dict, override: dict) -> dict:
    """Recursively merge override into base (non-destructive)."""
    result = {**base}
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


@dataclass
class DockerPulseConfig:
    model: str
    severity: str | None
    fix_only: bool
    output: str
    ollama_base_url: str
    server_port: int
    # Which files were actually loaded (for doctor display)
    loaded_files: list[Path] = field(default_factory=list)


def load_config() -> DockerPulseConfig:
    """Load and merge config from all sources (no CLI flags — those come later)."""
    merged = _DEFAULTS.copy()

    loaded_files: list[Path] = []

    # 1. User config
    if USER_CONFIG_PATH.is_file():
        user_data = _load_toml(USER_CONFIG_PATH)
        if user_data:
            merged = _merge(merged, user_data)
            loaded_files.append(USER_CONFIG_PATH)

    # 2. Project config (overrides user)
    project_path = _find_project_config()
    if project_path:
        project_data = _load_toml(project_path)
        if project_data:
            merged = _merge(merged, project_data)
            loaded_files.append(project_path)

    # 3. Environment variables (override everything)
    env_model = os.getenv("DOCKERPULSE_MODEL")
    env_severity = os.getenv("DOCKERPULSE_SEVERITY")
    env_fix_only = os.getenv("DOCKERPULSE_FIX_ONLY")
    env_output = os.getenv("DOCKERPULSE_OUTPUT")
    env_base_url = os.getenv("OLLAMA_BASE_URL") or os.getenv("DOCKERPULSE_OLLAMA_URL")
    env_port = os.getenv("DOCKERPULSE_PORT")

    defaults = merged.get("defaults", {})
    ollama = merged.get("ollama", {})
    server = merged.get("server", {})

    return DockerPulseConfig(
        model=env_model or defaults.get("model", _DEFAULTS["defaults"]["model"]),
        severity=env_severity or defaults.get("severity", _DEFAULTS["defaults"]["severity"]),
        fix_only=bool(env_fix_only)
        if env_fix_only is not None
        else bool(defaults.get("fix_only", _DEFAULTS["defaults"]["fix_only"])),
        output=env_output or defaults.get("output", _DEFAULTS["defaults"]["output"]),
        ollama_base_url=env_base_url or ollama.get("base_url", _DEFAULTS["ollama"]["base_url"]),
        server_port=int(env_port)
        if env_port
        else int(server.get("port", _DEFAULTS["server"]["port"])),
        loaded_files=loaded_files,
    )


def sample_config() -> str:
    """Return a commented sample TOML config file."""
    return """\
# DockerPulse configuration
# Place in ~/.config/dockerpulse/config.toml  (global)
# or .dockerpulse.toml in your project directory  (project, takes priority)
#
# CLI flags always override these values.
# Environment variables (DOCKERPULSE_MODEL, DOCKERPULSE_SEVERITY, etc.) also override.

[defaults]
model    = "qwen2.5-coder:3b"   # Ollama model for heal
severity = "critical,high"       # comma-separated: critical,high,medium,low
fix_only = false                  # only show/heal vulns with a known fix

[ollama]
base_url = "http://localhost:11434/v1"  # change for remote Ollama

[server]
port = 8000  # port for --transport sse
"""
