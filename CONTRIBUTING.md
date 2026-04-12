# Contributing to DockerPulse

Thank you for your interest! This document explains how the codebase is organised and how to extend it.

---

## Setup

### Option A — Dev Container (recommended)

Open the repo in VS Code and choose **Reopen in Container** when prompted (or
**Ctrl/Cmd+Shift+P → Dev Containers: Reopen in Container**).

The dev container builds the DockerPulse image, installs all dev dependencies,
configures the Ruff formatter, and mounts the Docker socket. Ollama should be
running on your host machine (`ollama serve`) — the container reaches it at
`http://host.docker.internal:11434` by default.

### Option B — Run the Docker Compose stack + `./dp`

For end-to-end testing with a real Ollama backend (no local Python needed):

```bash
make stack-up          # builds image, pulls model, starts MCP server
./dp doctor            # verify everything is healthy
./dp scan nginx:latest
```

The MCP SSE endpoint is available at `http://localhost:8000/sse`.

### Option C — Native Python install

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
├── cli/main.py                  # Public interface — Typer commands
├── core/
│   ├── factory.py               # Wires adapters from config
│   ├── filter.py                # Severity + fix_only filtering
│   └── orchestrator.py          # scan → filter → prompt → provider loop
├── mcp/server.py                # MCP tools (thin wrappers around core/)
├── ports/
│   ├── scanner.py               # Scanner ABC — scan(image) → ScanResult
│   └── ai_provider.py           # AIProvider ABC — complete() + stream_complete()
├── adapters/
│   ├── trivy_scanner.py         # Trivy binary + Docker fallback
│   ├── json_file_scanner.py     # Reads pre-generated Trivy JSON
│   ├── trivy_parser.py          # Trivy JSON → ScanResult
│   ├── docker_history.py        # docker history wrapper
│   └── ollama.py                # OllamaProvider (OpenAI-compatible)
├── prompts/                     # LLM system prompts (.md, one per format)
├── schema/vulnerability.py      # Pydantic data models
└── utils/prompts.py             # Prompt file loader (LRU-cached)
```

The data flow is always:

```
CLI command / MCP tool
  → core/factory.py          → create_scanner()  → Scanner adapter
                               → create_provider() → AIProvider adapter
  → orchestrator.run_scan()   → scanner.scan(image) → ScanResult
  → orchestrator.run_heal*()  → filter + prompt + provider → str / Iterator[str]
```

---

## How to add a new CLI command

1. Add a function decorated with `@app.command()` in [src/cli/main.py](src/cli/main.py).
2. Put business logic in `src/core/` — keep the CLI layer thin (argument parsing + Rich output only).
3. If the command calls an LLM, place the prompt in `src/prompts/<name>.md` and load it with `load_prompt("<name>")`.

---

## How to add a new scanner adapter

1. Create `src/adapters/<name>_scanner.py`.
2. Subclass `Scanner` from `src/ports/scanner.py`.
3. Implement `scan(image: str) -> ScanResult`. Raise `RuntimeError` on scanner failure.
4. Add a branch in `create_scanner()` in `src/core/factory.py`.
5. Add tests to `tests/unit/test_adapters.py`.

Example skeleton:
```python
from src.ports.scanner import Scanner
from src.schema.vulnerability import ScanResult

class GryperScanner(Scanner):
    def scan(self, image: str) -> ScanResult:
        ...
```

---

## How to add a new AI provider

1. Create `src/adapters/<name>.py`.
2. Subclass `AIProvider` from `src/ports/ai_provider.py`.
3. Implement `complete()` (required). `stream_complete()` defaults to yielding the full response.
4. Add a branch in `create_provider()` in `src/core/factory.py`.
5. Document any new environment variables in the README.

The existing `OpenAICompatibleProvider` in `src/adapters/openai_compatible.py` is a good reference — it handles `APIConnectionError`, `AuthenticationError`, `RateLimitError`, and `NotFoundError`, and detects the provider name from the URL for display in `doctor`.

Example skeleton:
```python
from src.ports.ai_provider import AIProvider

class MyProvider(AIProvider):
    def complete(self, system_prompt: str, user_prompt: str) -> str:
        ...
```

---

## How to add debug tracing to new code

All modules should use the shared logger instead of `print()` statements:

```python
from src.utils.trace import get_logger

_log = get_logger("my_module")   # logs under "dockerpulse.my_module"

_log.debug("doing thing: %s", value)   # only visible with -v / --verbose
```

Tracing is silent by default (WARNING level). Pass `-v` to any CLI command to enable DEBUG output with timestamps via Rich.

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

## Key make targets

| Target | What it does |
|---|---|
| `make stack-up` | Build & start the full Docker Compose stack |
| `make stack-down` | Stop containers (volumes preserved) |
| `make stack-restart` | Rebuild `dockerpulse` image and restart it |
| `make stack-logs` | Follow live logs |
| `make test` | Run unit tests |
| `make lint` | Ruff linter |
| `make ci` | Full pipeline: lint + format-check + tests |
| `make scan IMAGE=...` | Scan an image (native install) |
| `make heal IMAGE=...` | Stream a remediation plan (native install) |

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
