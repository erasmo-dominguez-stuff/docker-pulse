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
        "vuln_cap": 10,
        # Low temperature keeps remediation output (versions, package pins,
        # Dockerfile directives) as deterministic as the model allows.
        "temperature": 0.1,
    },
    "ollama": {
        "base_url": "http://localhost:11434/v1",
    },
    "provider": {
        "base_url": None,
        "api_key": None,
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
    vuln_cap: int
    # External provider (Groq, Cerebras, OpenRouter...)
    # If provider_api_key is set, Ollama is bypassed entirely.
    provider_base_url: str | None
    provider_api_key: str | None
    temperature: float = _DEFAULTS["defaults"]["temperature"]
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
    env_vuln_cap = os.getenv("DOCKERPULSE_VULN_CAP")
    env_temperature = os.getenv("DOCKERPULSE_TEMPERATURE")
    env_api_key = os.getenv("DOCKERPULSE_API_KEY")
    env_provider_url = os.getenv("DOCKERPULSE_PROVIDER_URL")

    defaults = merged.get("defaults", {})
    ollama = merged.get("ollama", {})
    server = merged.get("server", {})
    provider = merged.get("provider", {})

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
        vuln_cap=int(env_vuln_cap)
        if env_vuln_cap
        else int(defaults.get("vuln_cap", _DEFAULTS["defaults"]["vuln_cap"])),
        temperature=float(env_temperature)
        if env_temperature
        else float(defaults.get("temperature", _DEFAULTS["defaults"]["temperature"])),
        provider_api_key=env_api_key or provider.get("api_key") or None,
        provider_base_url=env_provider_url or provider.get("base_url") or None,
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
model    = "qwen2.5-coder:3b"   # model name (Ollama) or model ID (Groq/Cerebras/etc.)
severity = "critical,high"       # comma-separated: critical,high,medium,low
fix_only = false                  # only show/heal vulns with a known fix
vuln_cap = 10                     # max vulnerabilities sent to the LLM per heal request
temperature = 0.1                 # sampling temperature; low = more deterministic remediation

# ── Local Ollama (default, no API key needed) ─────────────────────────────
[ollama]
base_url = "http://localhost:11434/v1"  # change for remote Ollama

# ── External provider (Groq, Cerebras, OpenRouter, etc.) ─────────────────
# If api_key is set, Ollama is bypassed entirely.
# Uncomment and fill in to use a cloud provider:
#
# [provider]
# base_url = "https://api.groq.com/openai/v1"
# api_key  = "gsk_..."   # or: export DOCKERPULSE_API_KEY=gsk_...
#
# Popular free providers:
#   Groq:      https://api.groq.com/openai/v1       model: llama-3.3-70b-versatile
#   Cerebras:  https://api.cerebras.ai/v1            model: llama-3.3-70b
#   OpenRouter https://openrouter.ai/api/v1          model: meta-llama/llama-3.3-70b-instruct:free

[server]
port = 8000  # port for --transport sse
"""
