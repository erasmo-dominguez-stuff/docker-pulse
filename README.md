# DockerPulse

> AI-powered CLI to scan Docker images for vulnerabilities and generate actionable remediation plans — local with Ollama or cloud with any OpenAI-compatible API.

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-160%20passed-brightgreen.svg)]()
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

---

## What it does

DockerPulse follows a **Scan → Enrich → Heal** loop:

1. **Scan** — runs [Trivy](https://aquasecurity.github.io/trivy/) against any Docker image and presents a colour-coded CVE table.
2. **Heal** — sends the findings to an LLM and **streams** a concrete remediation plan (base-image upgrades, package pins, and a hardened Dockerfile with digest-pinned `FROM` and non-root `USER`). Works with a **local** [Ollama](https://ollama.ai/) instance or any **OpenAI-compatible remote API** (Groq, Cerebras, OpenRouter, etc.).
3. **Serve** — exposes the same tools as an [MCP server](https://modelcontextprotocol.io/) so Claude Desktop or any MCP client can call them.

**Local mode (default):** everything runs on your machine — no API keys, no data leaves your network.
**Cloud mode:** set a single `api_key` config option to route LLM calls to Groq, Cerebras, OpenRouter, or any OpenAI-compatible endpoint.

---

## Quick Start

### Option A — Docker Compose (zero install)

The only prerequisite is **Docker**. No Python, no Trivy, no Ollama.

```bash
git clone https://github.com/erasmo-dominguez-stuff/docker-pulse
cd docker-pulse
cp .env.example .env          # optional: edit OLLAMA_MODEL or DOCKERPULSE_PORT
make stack-up                  # builds image, pulls model, starts all services
```

`make stack-up` starts three services:
- **ollama** — LLM backend (GPU-enabled if available; models persisted in a Docker volume)
- **ollama-pull** — one-shot init container that pulls the configured model
- **dockerpulse** — MCP server at `http://localhost:8000/sse`

Use the `./dp` CLI wrapper for one-shot commands:

```bash
./dp doctor
./dp scan python:3.8-slim
./dp heal python:3.8-slim --severity critical,high --output dockerfile
```

> **GPU pass-through:** see the commented `deploy` block in `docker-compose.yml`.

### Option B — Native install

| Dependency | Install |
|---|---|
| Python ≥ 3.11 | <https://python.org> |
| Trivy (recommended) | `brew install trivy` — or Docker as fallback |
| Ollama + a model **or** an API key | Local: `brew install ollama && ollama pull deepseek-coder:6.7b` · Cloud: see [Configuration](#configuration) |

```bash
git clone https://github.com/erasmo-dominguez-stuff/docker-pulse
cd docker-pulse
pip install -e '.[dev]'
dockerpulse doctor             # verify everything is ready
```

> **No Trivy binary?** DockerPulse falls back to running `aquasec/trivy` in a container automatically.

---

## CLI Reference

### `dockerpulse scan`

Scan an image for CVEs and display a severity-coloured table.

```bash
dockerpulse scan <image> [OPTIONS]
```

| Option | Description |
|---|---|
| `--trivy-json FILE` | Use a pre-generated Trivy JSON instead of running Trivy |
| `-s, --severity LIST` | Comma-separated filter: `critical`, `high`, `medium`, `low` |

```bash
dockerpulse scan nginx:latest
dockerpulse scan python:3.8-slim --severity critical,high
```

### `dockerpulse heal`

Scan an image, then stream an AI-powered remediation plan.

```bash
dockerpulse heal <image> [OPTIONS]
```

| Option | Description |
|---|---|
| `--trivy-json FILE` | Use a pre-generated Trivy JSON |
| `-m, --model MODEL` | Override the LLM model (any Ollama or remote model) |
| `-s, --severity LIST` | Severity filter |
| `--fix-only` | Only include CVEs with a known fix |
| `-o, --output FORMAT` | `plan` (default), `dockerfile`, or `commands` |
| `--save FILE` | Write the generated output to a file |

```bash
dockerpulse heal python:3.8-slim
dockerpulse heal python:3.8-slim --output dockerfile --save Dockerfile.hardened
dockerpulse heal nginx:latest --severity critical,high --fix-only --output commands
```

### `dockerpulse doctor`

Check that all required dependencies are installed and reachable. Shows the active config, detected provider (local Ollama or remote API), and model status.

```bash
dockerpulse doctor
```

### `dockerpulse serve`

Start the MCP server for AI agent integration.

```bash
dockerpulse serve [OPTIONS]
```

| Option | Description |
|---|---|
| `-t, --transport MODE` | `stdio` (default — Claude Desktop) or `sse` (HTTP endpoint) |
| `-p, --port PORT` | Port for SSE transport (default from config) |

### Global options

| Option | Description |
|---|---|
| `-v, --verbose` | Enable debug tracing (timestamps, module names, full request details) |

---

## Configuration

DockerPulse uses a **layered config system** — each layer overrides the one below.

```
CLI flags  →  env vars  →  project config  →  user config  →  built-in defaults
(highest)                                                       (lowest)
```

### Config file format

```toml
# ~/.config/dockerpulse/config.toml  (user-wide)
# or .dockerpulse.toml               (per-project)

[defaults]
model    = "deepseek-coder:6.7b"     # model name (local Ollama or remote)
severity = "critical,high"           # filter: critical, high, medium, low
fix_only = false                     # only include CVEs with a known fix
vuln_cap = 10                        # max CVEs sent to the LLM per request

[ollama]
base_url = "http://localhost:11434/v1"

[provider]
# Uncomment to use an external OpenAI-compatible API instead of Ollama.
# When api_key is set the local Ollama check is skipped entirely.
# base_url = "https://api.groq.com/openai/v1"   # Groq (free tier)
# base_url = "https://api.cerebras.ai/v1"       # Cerebras (free tier)
# base_url = "https://openrouter.ai/api/v1"     # OpenRouter
# api_key  = "your_api_key_here"

[server]
port = 8000
```

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `DOCKERPULSE_MODEL` | `deepseek-coder:6.7b` | Model name |
| `DOCKERPULSE_SEVERITY` | all | Comma-separated severity filter |
| `DOCKERPULSE_FIX_ONLY` | `false` | Only CVEs with a fix |
| `DOCKERPULSE_VULN_CAP` | `10` | Max CVEs sent to the LLM |
| `OLLAMA_BASE_URL` | `http://localhost:11434/v1` | Ollama endpoint |
| `DOCKERPULSE_API_KEY` | — | External provider API key |
| `DOCKERPULSE_PROVIDER_URL` | — | External provider base URL |
| `DOCKERPULSE_PROMPTS_DIR` | built-in `src/prompts/` | Path to custom `.md` prompt files |
| `DOCKERPULSE_PORT` | `8000` | MCP server port |

### Using a remote LLM (Groq, Cerebras, OpenRouter, …)

No local GPU or RAM? Create a one-time config:

```toml
# ~/.config/dockerpulse/config.toml
[provider]
base_url = "https://api.groq.com/openai/v1"
api_key  = "gsk_..."           # free tier: console.groq.com

[defaults]
model = "llama-3.3-70b-versatile"
```

Then run the exact same commands — no other changes needed:

```bash
dockerpulse heal python:3.8-slim --output dockerfile
dockerpulse doctor    # → ✅ provider Groq (https://api.groq.com/openai/v1)
```

Any service that speaks `/v1/chat/completions` works: **Groq**, **Cerebras**, **OpenRouter**, **Together AI**, **Mistral**, **self-hosted vLLM**.

### Customising prompts

Prompts are plain Markdown files in `src/prompts/`. Override without touching source code:

```bash
cp src/prompts/heal_dockerfile.md ~/my-prompts/heal_dockerfile.md
# edit to taste
DOCKERPULSE_PROMPTS_DIR=~/my-prompts dockerpulse heal python:3.8-slim --output dockerfile
```

The three built-in prompts:
- `heal_system.md` — plain remediation plan (`--output plan`, default)
- `heal_dockerfile.md` — hardened Dockerfile with digest-pinned `FROM` + `USER nobody` (`--output dockerfile`)
- `heal_commands.md` — shell patch commands (`--output commands`)

---

## Recipes

> Copy-paste examples — each one is self-contained.

### Audit an image before shipping

```bash
dockerpulse scan python:3.8-slim
```
```
 Image: python:3.8-slim   Vulnerabilities: 233
──────────────────────────────────────────────────────────────────────
 CVE               Severity   Package        Installed   Fixed
 CVE-2023-45853    CRITICAL   zlib1g         1:1.2.13    1:1.2.13-1+b1
 CVE-2024-0727     HIGH       libssl3        3.0.11      3.0.13-1
 ...
──────────────────────────────────────────────────────────────────────
 CRITICAL: 3   HIGH: 36   MEDIUM: 98   LOW: 96
```

### Focus only on what you can actually fix

```bash
dockerpulse scan python:3.8-slim --severity critical,high
```

### Stream a remediation plan

```bash
dockerpulse heal python:3.8-slim
```
```
Scanning python:3.8-slim...
Found 233 vulnerabilities:  CRITICAL: 3  HIGH: 36  MEDIUM: 98  LOW: 96
Sending 10 vulnerabilities to LLM
🤖 Generating remediation plan with deepseek-coder:6.7b...

## Remediation Plan
### 1. Update base image
Switch from python:3.8-slim to python:3.12-slim ...
```

### Generate a hardened Dockerfile

```bash
dockerpulse heal python:3.8-slim \
  --severity critical,high \
  --fix-only \
  --output dockerfile \
  --save Dockerfile.hardened
```
```dockerfile
FROM python:3.8-slim@sha256:abc123...
RUN apt-get update && apt-get install -y --no-install-recommends \
    libexpat1=2.5.0-1+deb12u2 \
    libssl3=3.0.13-1 \
    zlib1g=1:1.2.13-1+b1 \
    && rm -rf /var/lib/apt/lists/*
USER nobody
```

### Generate shell patch commands

```bash
dockerpulse heal python:3.8-slim --output commands --fix-only
```

### Skip noise — only CVEs with a patch

```bash
dockerpulse heal python:3.8-slim --severity critical,high --fix-only
```
```
39 of 233 match filters (CRITICAL,HIGH + has fix)
Sending 10 vulnerabilities to LLM (top 10 of 39)
```

### Swap the model on the fly

```bash
dockerpulse heal nginx:latest --model llama3:latest
dockerpulse heal nginx:latest --model codellama:13b
```

### Diagnose your setup

```bash
dockerpulse doctor
```
```
Config files:
  ✅ /Users/you/.config/dockerpulse/config.toml
Active defaults:
  model    = llama-3.3-70b-versatile
  severity = (all)
  vuln_cap = 10

✅ trivy    Trivy (version 0.64.1)
✅ provider Groq (https://api.groq.com/openai/v1)  key: gsk_***
```

---

## MCP Server

DockerPulse exposes three tools via the [Model Context Protocol](https://modelcontextprotocol.io/):

| Tool | Description |
|---|---|
| `scan_image(image)` | Scan and return `ScanResult` as a dict |
| `heal_image(image, severity?, fix_only?, output_format?)` | AI-powered remediation plan |
| `get_image_history(image)` | `docker history --no-trunc` output |

### Claude Desktop — native install

```json
{
  "mcpServers": {
    "dockerpulse": {
      "command": "dockerpulse",
      "args": ["serve"]
    }
  }
}
```

### Claude Desktop — Docker Compose stack

With `make stack-up` running, point your client at the SSE endpoint:

```json
{
  "mcpServers": {
    "dockerpulse": {
      "url": "http://localhost:8000/sse"
    }
  }
}
```

Then ask Claude: _"Scan nginx:latest for vulnerabilities"_ — no terminal needed.

---

## GitHub Actions

Block PRs on CRITICAL CVEs:

```yaml
# .github/workflows/security.yml
steps:
  - name: Scan image
    uses: erasmo-dominguez-stuff/docker-pulse@main
    with:
      image: python:3.8-slim
      severity: critical,high
      fail-on: CRITICAL
```

Results are posted to the **job summary**. The raw Trivy JSON is available via the `trivy-json` output for upload as an artifact. For `heal`, point the action at a self-hosted runner with Ollama, or pass `ollama-url` as a secret.

See [examples/workflows/ci-scan.yml](examples/workflows/ci-scan.yml) for all usage patterns.

---

## Architecture

### High-level data flow

```
┌─────────────┐    ┌──────────────────────────────────────────────────────────┐
│  User / CI  │    │                      DockerPulse                         │
│             │    │                                                          │
│  CLI        │───▶│  cli/main.py          (Typer — input + display only)     │
│  MCP client │───▶│  mcp/server.py        (FastMCP — tool wrappers only)     │
└─────────────┘    │         │                                                │
                   │         ▼                                                │
                   │  core/orchestrator.py  ◀── business logic lives here    │
                   │    │            │                                        │
                   │    ▼            ▼                                        │
                   │ adapters/trivy_scanner.py  adapters/ollama.py            │
                   │                            adapters/openai_compatible.py │
                   │    │                              │                      │
                   │    ▼                              ▼                      │
                   │  [Trivy binary]   [Ollama / Groq / Cerebras / …]         │
                   └──────────────────────────────────────────────────────────┘
```

### Layer responsibilities

| Layer | Path | Responsibility |
|---|---|---|
| **CLI** | `src/cli/main.py` | Parse arguments, render Rich tables/spinners, stream output to terminal |
| **MCP server** | `src/mcp/server.py` | Expose tools to LLM clients — thin wrappers only |
| **Orchestrator** | `src/core/orchestrator.py` | All business logic: scan → filter → prompt → provider |
| **Scanner adapters** | `src/adapters/trivy_scanner.py`, `json_file_scanner.py` | Run Trivy (Docker fallback) or read pre-generated JSON; extract image digest |
| **Provider adapters** | `src/adapters/ollama.py`, `openai_compatible.py` | `OllamaProvider` (local) and `OpenAICompatibleProvider` (Groq, Cerebras, …) |
| **Config** | `src/utils/config.py` | Layered config: built-in defaults → user TOML → project TOML → env vars → CLI flags |
| **Tracing** | `src/utils/trace.py` | `get_logger()` + `setup_logging(verbose)` — structured debug output behind `-v` |
| **Prompts** | `src/utils/prompts.py` | `load_prompt()` — LRU-cached `.md` file reader; overridable via `DOCKERPULSE_PROMPTS_DIR` |
| **Schema** | `src/schema/vulnerability.py` | Pydantic v2 models — the only shared data contract |

**Rule**: no business logic in CLI or MCP layers. Both call `orchestrator.py` and only format / display the result.

### Scan pipeline

```
run_scan(scanner, image) → ScanResult
  └─▶ scanner.scan(image)
        ├─ TrivyScanner     → subprocess trivy / docker fallback → parse JSON
        └─ JsonFileScanner  → file read → parse JSON
  └─▶ ScanResult(target, scanner="trivy", vulnerabilities=[...], digest=...)
```

### Heal pipeline

```
run_heal_stream(scan_result, provider, severities, fix_only, output_format, vuln_cap)
  └─▶ filter_vulnerabilities(vulns, severities, fix_only)
  └─▶ vulns[:vuln_cap]                             # cap to avoid token overflow
  └─▶ _build_heal_prompt(target, capped_vulns, digest)
        └─ "- CVE-xxxx | pkg ver → fix | SEVERITY"
           + "Pinned reference: image@sha256:..." when digest available
  └─▶ load_prompt(prompt_name)                      # LRU-cached from src/prompts/
  └─▶ provider.stream_complete(system_prompt, user_prompt)
        ├─ OllamaProvider           → POST /v1/chat/completions (stream=True)
        └─ OpenAICompatibleProvider → POST /v1/chat/completions (stream=True)
           yields tokens → CLI prints them as they arrive
```

### Scanner port

```python
# src/ports/scanner.py
class Scanner(ABC):
    @abstractmethod
    def scan(self, image: str) -> ScanResult: ...
```

Adding a new scanner means creating `src/adapters/<name>_scanner.py`, subclassing `Scanner`, and adding one branch to `create_scanner()` in `src/core/factory.py`.

### Provider port

```python
# src/ports/ai_provider.py
class AIProvider(ABC):
    def complete(self, system_prompt, user_prompt) -> str: ...
    def stream_complete(self, system_prompt, user_prompt) -> Iterator[str]: ...
```

Adding a new provider means one file in `src/adapters/`, one branch in `create_provider()`, zero changes elsewhere. Error handling is centralised in each provider's `_wrap()` helper.

---

## Project structure

```
docker-pulse/
├── src/
│   ├── cli/main.py                  # Typer CLI (scan, heal, serve, doctor)
│   ├── core/
│   │   ├── factory.py               # Creates scanner/provider from config
│   │   ├── filter.py                # Severity + fix_only filtering
│   │   └── orchestrator.py          # scan → filter → prompt → provider loop
│   ├── mcp/server.py                # FastMCP tools (scan_image, heal_image, get_image_history)
│   ├── ports/
│   │   ├── scanner.py               # Scanner ABC
│   │   └── ai_provider.py           # AIProvider ABC
│   ├── adapters/
│   │   ├── trivy_scanner.py         # Trivy binary + Docker fallback + digest extraction
│   │   ├── json_file_scanner.py     # Reads pre-generated Trivy JSON from disk
│   │   ├── trivy_parser.py          # Trivy JSON → ScanResult (digest from RepoDigests)
│   │   ├── docker_history.py        # docker history --no-trunc wrapper
│   │   ├── ollama.py                # OllamaProvider — local Ollama HTTP API
│   │   └── openai_compatible.py     # OpenAICompatibleProvider — Groq, Cerebras, OpenRouter, …
│   ├── prompts/                     # LLM system prompts (.md, one per output format)
│   ├── schema/vulnerability.py      # Pydantic v2: Vulnerability, ScanResult (+ digest field)
│   └── utils/
│       ├── config.py                # Layered config loader (TOML files + env vars)
│       ├── prompts.py               # load_prompt() — LRU-cached file read
│       └── trace.py                 # get_logger(), setup_logging(verbose) — Rich logging
├── tests/unit/
│   ├── test_adapters.py             # TrivyScanner, parser, digest, DockerHistory
│   ├── test_config.py               # Config loading, env vars, layered merge
│   ├── test_core.py                 # Orchestrator, filter, factory, prompt building
│   ├── test_mcp_server.py           # MCP tool delegation
│   ├── test_ollama.py               # OllamaProvider
│   ├── test_openai_compatible.py    # OpenAICompatibleProvider + factory routing
│   └── test_prompts.py              # Prompt loading + cache
├── examples/
│   ├── dirty/Dockerfile             # Intentionally insecure image for testing
│   └── workflows/ci-scan.yml        # GitHub Actions usage patterns
├── docs/
│   └── rag-architecture.md          # RAG enrichment proposal
├── pyproject.toml
├── Makefile
├── docker-compose.yml
└── CONTRIBUTING.md
```

---

## Development

### Dev Container (recommended)

Open the repo in VS Code → **Ctrl/Cmd+Shift+P → Dev Containers: Reopen in Container**.

The container installs all dev dependencies, mounts the Docker socket, sets `OLLAMA_BASE_URL=http://host.docker.internal:11434`, and configures Ruff format-on-save.

Start Ollama on your host (`ollama serve`) before opening the container.

### Native setup

```bash
pip install -e '.[dev]'
```

### Running tests and lint

```bash
make test            # pytest tests/unit/ -v
make lint            # ruff check src tests
make ci              # lint + format-check + tests in one shot
```

### Make targets

```bash
# Stack (containerised)
make stack-up          # build & start (Ollama + model pull + MCP server)
make stack-down        # stop containers (volumes preserved)
make stack-logs        # follow live logs
make stack-ps          # container status
make stack-restart     # rebuild dockerpulse after code changes

# Native CLI
make doctor            # check dependencies
make scan IMAGE=...    # scan an image
make heal IMAGE=...    # streaming remediation plan
make heal-dockerfile   # save Dockerfile.hardened
make heal-commands     # generate shell patch commands

# Development
make test              # unit tests
make lint              # ruff check
make ci                # full pipeline: lint + format-check + tests
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add new providers, scanners, CLI commands, or MCP tools.

---

## Landscape & Honest Comparison

DockerPulse is a local-first, open-source **AI remediation layer** on top of Trivy. It is not a full security platform — there is no dashboard, no policy engine, no registry integration.

| Feature | DockerPulse | Docker Scout | Snyk Container | Grype | Trivy alone |
|---|:---:|:---:|:---:|:---:|:---:|
| **CVE scanning** | ✅ via Trivy | ✅ | ✅ | ✅ | ✅ |
| **AI remediation** | ✅ streaming | ⚠️ static tips | ✅ DeepCode AI | ❌ | ❌ |
| **Runs fully local** | ✅ | ❌ | ❌ | ✅ | ✅ |
| **Local LLM (Ollama)** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **Cloud LLM** | ✅ Groq / Cerebras / OpenRouter | ❌ | ❌ | ❌ | ❌ |
| **Multiple output formats** | ✅ plan / Dockerfile / commands | ❌ | ❌ | ❌ | ❌ |
| **Custom prompts** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **MCP server** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **Pluggable architecture** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **SBOM** | ❌ | ✅ | ✅ | ✅ | ✅ |
| **IaC / Dockerfile linting** | ❌ | ❌ | ✅ | ❌ | ✅ |
| **Secret scanning** | ❌ | ❌ | ✅ | ❌ | ✅ |
| **Dashboard / GUI** | ❌ | ✅ | ✅ | ❌ | ❌ |
| **Auto PR with fix** | ❌ | ❌ | ✅ | ❌ | ❌ |
| **Open source** | ✅ | ⚠️ CLI only | ❌ | ✅ | ✅ |
| **Price** | Free | Freemium | Freemium | Free | Free |

**Where DockerPulse wins:** local *or* cloud LLM remediation with streaming output, MCP agent integration, custom prompts, and a pluggable scanner/provider architecture.

**Where DockerPulse loses:** no SBOM, no IaC/secret scanning, no dashboard, no registry webhooks, no PR generation. For those needs, Trivy + Snyk is a proven combination.

---

## Roadmap

- [x] `scan` — CVE table with Trivy
- [x] `heal` — streaming LLM remediation (plan / Dockerfile / commands)
- [x] `doctor` — dependency checker
- [x] MCP server — `scan_image`, `heal_image`, `get_image_history`
- [x] Hexagonal architecture — pluggable `Scanner` and `AIProvider` ports
- [x] External providers — Groq, Cerebras, OpenRouter via OpenAI-compatible API
- [x] GitHub Actions — reusable workflow with `fail-on` threshold
- [ ] RAG + CVE enrichment — real-time NVD/GHSA context ([docs/rag-architecture.md](docs/rag-architecture.md))
- [ ] SBOM generation — CycloneDX / SPDX
- [ ] Grype adapter — second scanner source
- [ ] Scan history — SQLite persistence per image
- [ ] Image diff — compare security posture between versions
- [ ] Auto PR generation — GitHub PR with hardened Dockerfile

---

## License

MIT
