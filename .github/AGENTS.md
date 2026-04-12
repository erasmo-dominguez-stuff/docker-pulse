# DockerPulse — AI Agent Instructions

This file guides AI assistants (GitHub Copilot, Claude, Cursor, etc.) working on this repository.
Read it before suggesting or generating any code.

---

## Project summary

DockerPulse is a Python CLI tool. It scans Docker images with Trivy and uses a local LLM (Ollama) to
generate remediation plans. The core loop is: **Scan → Enrich → Heal**.

Stack: Python 3.11+, Typer, Rich, Pydantic v2, FastMCP, OpenAI-compatible client (for Ollama).

---

## Architecture rules

### Layer boundaries — enforce strictly

| Layer | Path | Allowed to call |
|---|---|---|
| CLI | `src/cli/main.py` | `src/core/` only |
| Core | `src/core/` | `src/utils/`, `src/schema/`, ports (via ABC) |
| MCP server | `src/mcp/server.py` | `src/core/` only |
| Adapters | `src/adapters/` | external systems only |
| Utils | `src/utils/` | `src/schema/` only |

**No circular imports. No business logic in `src/cli/` or `src/mcp/`.**

### Data flow

```
CLI command
  → orchestrator.run_scan()    → trivy.py → parser.py → ScanResult
  → orchestrator.run_heal*()   → prompts.py + provider → str / Iterator[str]
```

---

## How to validate new logic before committing

1. **Run tests first**: `pytest tests/unit/ -v`
2. **Lint**: `ruff check src tests`
3. **Type-check mentally**: all public functions must have type annotations.
4. For any new module `src/x/y.py`, create `tests/unit/test_y.py`.

---

## Conventions

### Python style
- Python 3.11+ syntax: use `str | None` not `Optional[str]`, `list[T]` not `List[T]`.
- Type-annotate all function signatures (parameters + return type).
- No `print()` in library code — use the `Console` from Rich only in `src/cli/`.
- No bare `except:` — always catch a specific exception type.
- Raise `RuntimeError` for user-facing operational failures (missing tool, bad input).

### Adding a new CLI command
```python
# src/cli/main.py
@app.command()
def my_command(image: str = typer.Argument(..., help="...")):
    """One-line docstring shown in --help."""
    from src.core.orchestrator import run_something  # lazy import keeps startup fast
    with console.status("Working..."):
        result = run_something(image)
    console.print(result)
```

### Adding a new provider
- Subclass `AIProvider` from `src/ports/ai_provider.py`.
- Implement `complete(system_prompt, user_prompt) -> str`.
- Optionally override `stream_complete()` for token streaming.
- Read config from constructor args + env vars. Document in `docs/configuration.md`.
- File: `src/adapters/<name>.py`.

### Adding a new prompt
- Create `src/prompts/<name>.md` — plain text, context-free (no Python).
- Load with `load_prompt("<name>")` from `src/utils/prompts.py`.
- Never hardcode prompt strings in `.py` files.

### Adding a new MCP tool
```python
# src/mcp/server.py
@mcp.tool()
def my_tool(image: str) -> dict:
    """Description shown to the LLM client."""
    from src.core.orchestrator import run_something
    result = run_something(image)
    return result.model_dump()
```

### Pydantic models
- All data models live in `src/schema/`.
- Use `model_dump()` to serialise — never access `__dict__`.
- Fields are lowercase snake_case.

---

## Test conventions

- Unit tests: no external processes, no network, no filesystem writes.
- Use inline JSON strings as fixtures (see `test_parser.py` for the pattern).
- Test file naming: `tests/unit/test_<module_stem>.py`.
- Prefer `assert result == expected` over `assert result is not None`.

---

## What NOT to do

- Do not add dependencies without updating `pyproject.toml` and noting them in the PR.
- Do not add retry loops, caching, or fallback logic unless the feature explicitly requires it.
- Do not create helper functions or abstractions for one-off operations.
- Do not add `try/except` blocks around code that cannot raise in normal operation.
- Do not modify `src/schema/vulnerability.py` field names — they map directly to Trivy's JSON output.

---

## Key files quick reference

| File | Purpose |
|---|---|
| `src/schema/vulnerability.py` | `Vulnerability` and `ScanResult` Pydantic models |
| `src/adapters/trivy_parser.py` | `parse_trivy_json(raw_json, target) -> ScanResult` |
| `src/adapters/trivy_scanner.py` | `TrivyScanner` — binary + Docker fallback + digest extraction |
| `src/ports/ai_provider.py` | `AIProvider` ABC |
| `src/adapters/ollama.py` | `OllamaProvider` — local Ollama via OpenAI-compatible HTTP |
| `src/adapters/openai_compatible.py` | `OpenAICompatibleProvider` — Groq, Cerebras, OpenRouter, vLLM |
| `src/core/orchestrator.py` | `run_scan()`, `run_heal()`, `run_heal_stream()` |
| `src/utils/prompts.py` | `load_prompt(name) -> str` (LRU-cached file reader) |
| `src/prompts/heal_system.md` | System prompt for `--output plan` (default) |
| `src/prompts/heal_dockerfile.md` | System prompt for `--output dockerfile` |
| `src/cli/main.py` | Commands: `scan`, `heal`, `doctor`, `serve` |
| `src/mcp/server.py` | MCP tools: `scan_image`, `heal_image`, `get_image_history` |
