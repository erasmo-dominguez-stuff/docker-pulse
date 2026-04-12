# Contributing to DockerPulse

Thank you for your interest! This document explains how the codebase is organised, how to extend it, and how to keep the test suite healthy.

---

## Setup

### Option A — Dev Container (recommended)

Open the repo in VS Code and choose **Reopen in Container** when prompted (or
**Ctrl/Cmd+Shift+P → Dev Containers: Reopen in Container**).

The dev container builds the DockerPulse image, installs all dev dependencies,
configures the Ruff formatter, and mounts the Docker socket. Ollama should be
running on your host machine (`ollama serve`) — the container reaches it at
`http://host.docker.internal:11434` by default.

### Option B — Docker Compose stack + `./dp`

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
dockerpulse doctor
pytest
```

---

## Architecture

DockerPulse uses a **hexagonal architecture** (ports & adapters). Business logic lives in `core/`, entry points (CLI, MCP) are thin wrappers, and all I/O goes through abstract ports implemented by concrete adapters.

```
src/
├── cli/main.py                  # Typer commands — argument parsing + Rich display only
├── core/
│   ├── factory.py               # Wires adapters from config (create_scanner, create_provider)
│   ├── filter.py                # Severity + fix_only filtering
│   └── orchestrator.py          # scan → filter → prompt → provider loop
├── mcp/server.py                # MCP tools (thin wrappers around core/)
├── ports/
│   ├── scanner.py               # Scanner ABC — scan(image) → ScanResult
│   └── ai_provider.py           # AIProvider ABC — complete() + stream_complete()
├── adapters/
│   ├── trivy_scanner.py         # Trivy binary + Docker fallback + digest extraction
│   ├── json_file_scanner.py     # Reads pre-generated Trivy JSON
│   ├── trivy_parser.py          # Trivy JSON → ScanResult (digest from RepoDigests)
│   ├── docker_history.py        # docker history wrapper
│   ├── ollama.py                # OllamaProvider (local Ollama — OpenAI-compatible HTTP)
│   └── openai_compatible.py     # OpenAICompatibleProvider (Groq, Cerebras, OpenRouter, …)
├── prompts/                     # LLM system prompts (.md, one per output format)
├── schema/vulnerability.py      # Pydantic v2: Vulnerability, ScanResult (+ digest)
└── utils/
    ├── config.py                # Layered config loader (TOML files + env vars)
    ├── prompts.py               # load_prompt() — LRU-cached file reader
    └── trace.py                 # get_logger(), setup_logging(verbose) — Rich logging
```

### Data flow

Every user action — whether it comes from the CLI or an MCP client — follows the same path through the system:

```
CLI command / MCP tool
  → core/factory.py
      → create_scanner()    → TrivyScanner | JsonFileScanner
      → create_provider()   → OllamaProvider | OpenAICompatibleProvider
  → orchestrator.run_scan()
      → scanner.scan(image) → ScanResult (includes digest when available)
  → orchestrator.run_heal*()
      → filter_vulnerabilities(vulns, severities, fix_only)
      → _build_heal_prompt(target, capped_vulns, digest)
      → load_prompt(format)
      → provider.stream_complete(system, user)
      → yields tokens → CLI prints / MCP returns
```

### Provider routing

`create_provider()` in `factory.py` checks whether `api_key` is present:

- **`api_key` set** → `OpenAICompatibleProvider` — works with Groq, Cerebras, OpenRouter, Together AI, Mistral, self-hosted vLLM, or any `/v1/chat/completions` endpoint.
- **`api_key` not set** → `OllamaProvider` — assumes a local Ollama instance.

Both providers share the same port interface (`AIProvider`), so the orchestrator and CLI are completely unaware of which one is in use.

### Config system

The config system is implemented in `src/utils/config.py`. It merges four layers (highest priority first):

1. **CLI flags** — passed directly as function arguments (never stored)
2. **Environment variables** — `DOCKERPULSE_*` prefix
3. **Project config** — `.dockerpulse.toml` in the current or any parent directory
4. **User config** — `~/.config/dockerpulse/config.toml`
5. **Built-in defaults** — `_DEFAULTS` dictionary in `config.py`

The merge is shallow per section (`[defaults]`, `[ollama]`, `[provider]`, `[server]`). A project config partially overrides the user config — only keys explicitly set are replaced.

---

## How to add a new CLI command

1. Add a function decorated with `@app.command()` in `src/cli/main.py`.
2. Put business logic in `src/core/` — keep the CLI layer thin (argument parsing + Rich output only).
3. If the command calls an LLM, place the prompt in `src/prompts/<name>.md` and load it with `load_prompt("<name>")`.

---

## How to add a new scanner adapter

1. Create `src/adapters/<name>_scanner.py`.
2. Subclass `Scanner` from `src/ports/scanner.py`.
3. Implement `scan(image: str) -> ScanResult`. Raise `RuntimeError` on failure.
4. Add a branch in `create_scanner()` in `src/core/factory.py`.
5. Add tests to `tests/unit/test_adapters.py`.

```python
from src.ports.scanner import Scanner
from src.schema.vulnerability import ScanResult

class GrypeScanner(Scanner):
    def scan(self, image: str) -> ScanResult:
        ...
```

---

## How to add a new AI provider

1. Create `src/adapters/<name>.py`.
2. Subclass `AIProvider` from `src/ports/ai_provider.py`.
3. Implement `complete()` (required). `stream_complete()` defaults to yielding the full response.
4. Add a branch in `create_provider()` in `src/core/factory.py`.
5. Document any new env vars in the README.

```python
from src.ports.ai_provider import AIProvider

class AnthropicProvider(AIProvider):
    def complete(self, system_prompt: str, user_prompt: str) -> str:
        ...
```

The existing `OpenAICompatibleProvider` in `src/adapters/openai_compatible.py` is a good reference — it handles `APIConnectionError`, `AuthenticationError`, `RateLimitError`, and `NotFoundError`, and detects the provider name from the URL for display in `doctor`.

---

## How to add a new prompt

1. Create `src/prompts/<name>.md` with the system prompt text.
2. Call `load_prompt("<name>")` in `src/core/orchestrator.py` (or any core module).
3. Users can override by pointing `DOCKERPULSE_PROMPTS_DIR` to their own directory.

---

## How to add a new MCP tool

1. Add a function decorated with `@mcp.tool()` in `src/mcp/server.py`.
2. The function should call existing `src/core/` helpers — no business logic in the server.
3. Return serialisable data (dicts, strings). MCP clients receive the response as JSON.

---

## How to add a new config option

1. Add the field to `DockerPulseConfig` in `src/utils/config.py`.
2. Add a default value to the `_DEFAULTS` dict.
3. Map an env var in the `# --- env overrides ---` section of `load_config()`.
4. Add the key to the appropriate TOML section in `sample_config()`.
5. Update the README environment variables table.
6. Add test cases in `tests/unit/test_config.py`.

---

## Debug tracing

All modules should use the shared logger instead of `print()`:

```python
from src.utils.trace import get_logger

_log = get_logger("my_module")    # logs under "dockerpulse.my_module"

_log.debug("doing thing: %s", value)   # only visible with -v / --verbose
```

Tracing is silent by default (WARNING level). Pass `-v` to any CLI command to enable DEBUG output with timestamps via Rich.

---

## Code style

```bash
ruff check src tests      # lint
ruff format src tests     # format
```

Rules are defined in `pyproject.toml` (`[tool.ruff]`). The CI gate enforces them.

---

## Tests

### Running tests

```bash
pytest                        # all tests
pytest tests/unit/            # unit tests only
pytest -k parser              # filter by name
make ci                       # lint + format-check + tests
```

### Test organisation

Each source module has a corresponding test file in `tests/unit/`:

| Source | Test file |
|---|---|
| `src/adapters/trivy_scanner.py`, `trivy_parser.py`, `json_file_scanner.py`, `docker_history.py` | `test_adapters.py` |
| `src/utils/config.py` | `test_config.py` |
| `src/core/orchestrator.py`, `filter.py`, `factory.py` | `test_core.py` |
| `src/mcp/server.py` | `test_mcp_server.py` |
| `src/adapters/ollama.py` | `test_ollama.py` |
| `src/adapters/openai_compatible.py` | `test_openai_compatible.py` |
| `src/utils/prompts.py` | `test_prompts.py` |

### Test conventions

- **Unit tests must not call external processes or network.** All subprocess and HTTP calls are mocked.
- **Use inline fixtures** (plain dicts/strings) for small payloads rather than fixture files.
- **Test names** follow `test_<what>_<condition>` — e.g., `test_fast_fail_when_registry_unreachable`, `test_digest_absent_from_prompt_when_none`.
- **Helper factories** (`_vuln()`, `_scan()`, etc.) live in each test file. Shared fixtures go in `conftest.py`.
- **New modules** should have a corresponding `test_<module>.py`.

### What to test

- **Happy path**: the feature works with valid input.
- **Error paths**: invalid input, network failures, missing dependencies → verify user-facing error messages.
- **Edge cases**: empty lists, `None` values, boundary conditions (e.g., `vuln_cap` exactly equal to vulnerability count).
- **Integration between layers**: factory routes to the correct adapter; config merges layers correctly.

---

## Key make targets

| Target | What it does |
|---|---|
| `make stack-up` | Build & start the full Docker Compose stack |
| `make stack-down` | Stop containers (volumes preserved) |
| `make stack-restart` | Rebuild `dockerpulse` image and restart |
| `make stack-logs` | Follow live logs |
| `make test` | Run unit tests |
| `make lint` | Ruff linter |
| `make ci` | Full pipeline: lint + format-check + tests |
| `make scan IMAGE=...` | Scan an image (native install) |
| `make heal IMAGE=...` | Stream a remediation plan |

---

## Pull request checklist

- [ ] `make ci` passes (lint + format + tests)
- [ ] README updated if new command or env var added
- [ ] CONTRIBUTING architecture tree updated if new module added
- [ ] New prompt files committed if added
