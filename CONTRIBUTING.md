# Contributing to DockerPulse

Thank you for your interest! This document explains how the codebase is organised and how to extend it.

---

## Setup

```bash
git clone https://github.com/erasmo-dominguez-stuff/docker-pulse
cd docker-pulse
pip install -e '.[dev]'
```

Verify your environment:
```bash
dockerpulse doctor
pytest
```

---

## Architecture

```
src/
├── cli/main.py           # Public interface — Typer commands
├── core/
│   ├── trivy.py          # External tool integration (scan)
│   └── orchestrator.py   # Combines scanner + provider into a result
├── mcp/server.py         # MCP tools (thin wrappers around core/)
├── prompts/              # LLM prompt templates (.md files, one per prompt)
├── providers/
│   ├── base.py           # AIProvider ABC
│   └── ollama.py         # Ollama implementation
├── schema/vulnerability.py  # Pydantic data models
└── utils/
    ├── parser.py         # Trivy JSON → ScanResult
    └── prompts.py        # Prompt file loader
```

The data flow is always:

```
CLI command
  → orchestrator.run_scan()    → trivy.py → parser.py → ScanResult
  → orchestrator.run_heal*()   → prompts.py + provider.py → str/Iterator[str]
```

---

## How to add a new CLI command

1. Add a function decorated with `@app.command()` in [src/cli/main.py](src/cli/main.py).
2. Put business logic in `src/core/` — keep the CLI layer thin (argument parsing + Rich output only).
3. If the command calls an LLM, place the prompt in `src/prompts/<name>.md` and load it with `load_prompt("<name>")`.

---

## How to add a new AI provider

1. Create `src/providers/<name>.py`.
2. Subclass `AIProvider` from `src/providers/base.py`.
3. Implement `complete()` (required) and optionally `stream_complete()` (defaults to yielding the full response).
4. Accept configuration via constructor parameters or environment variables — document them in the README.

Example skeleton:
```python
from src.providers.base import AIProvider

class MyProvider(AIProvider):
    def complete(self, system_prompt: str, user_prompt: str) -> str:
        ...
```

---

## How to add a new MCP tool

1. Add a function decorated with `@mcp.tool()` in [src/mcp/server.py](src/mcp/server.py).
2. The function should call existing `core/` helpers — do not put business logic directly in the server.

---

## How to add a new prompt

1. Create `src/prompts/<name>.md` with the system prompt text.
2. Call `load_prompt("<name>")` anywhere in `src/core/`.
3. Users can override by pointing `DOCKERPULSE_PROMPTS_DIR` to their own directory.

---

## Code style

```bash
ruff check src tests      # lint
ruff format src tests     # format
```

Rules are defined in `pyproject.toml` (`[tool.ruff]`). The CI gate enforces them.

---

## Tests

```bash
pytest                # all tests
pytest tests/unit/    # unit tests only
pytest -k parser      # filter by name
```

- **Unit tests** live in `tests/unit/` and must not call external processes or network.
- Use inline fixtures (plain dicts/strings) rather than fixture files for small payloads.
- New modules should have a corresponding `test_<module>.py`.

---

## Pull request checklist

- [ ] `pytest` passes
- [ ] `ruff check` passes
- [ ] README updated if new command/env var added
- [ ] New prompt files committed if added
