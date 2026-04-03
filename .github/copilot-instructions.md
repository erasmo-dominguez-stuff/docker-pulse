---
applyTo: "**"
---

# DockerPulse — Copilot Instructions

You are helping develop **DockerPulse**, a Python CLI tool that scans Docker images with Trivy and uses a local LLM (Ollama) to stream remediation plans. Read `AGENTS.md` for the full architecture reference before suggesting changes.

## Quick context

- **Entry point**: `src/cli/main.py` — Typer commands (`scan`, `heal`, `doctor`, `serve`)
- **Business logic**: `src/core/orchestrator.py` — never put logic in CLI or MCP layers
- **LLM providers**: subclass `AIProvider` in `src/providers/base.py`
- **Prompts**: plain `.md` files in `src/prompts/`, loaded via `load_prompt()` — never hardcode strings
- **Data models**: Pydantic v2 in `src/schema/vulnerability.py` — do not rename fields
- **Tests**: `pytest tests/unit/` — no network, no subprocesses in unit tests

## Style rules (enforced by ruff)

- Python 3.11+ syntax: `str | None`, `list[T]`, `tuple[A, B]`
- All function signatures must have type annotations
- `console.print()` only in `src/cli/`; no `print()` in library code
- Import order: stdlib → third-party → local (`src.*`)

## When adding features

1. Start from the schema/data model if new data is needed
2. Add core logic in `src/core/`
3. Add/update the prompt in `src/prompts/` if LLM is involved
4. Expose via CLI in `src/cli/main.py` and/or MCP in `src/mcp/server.py`
5. Write a `tests/unit/test_<module>.py`

## When asked to validate code

Run (or suggest running):
```bash
pytest tests/unit/ -v
ruff check src tests
```
