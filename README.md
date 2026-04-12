# DockerPulse

> AI-powered CLI to scan Docker images for vulnerabilities and generate actionable remediation plans — local with Ollama or cloud with any OpenAI-compatible API.

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-129%20passed-brightgreen.svg)]()
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

---

## What it does

DockerPulse follows a **Scan → Enrich → Heal** loop:

1. **Scan** — runs [Trivy](https://aquasecurity.github.io/trivy/) against any Docker image and presents a colour-coded CVE table.
2. **Heal** — sends the findings to an LLM and **streams** a concrete remediation plan (base-image upgrades, package pins, and a hardened Dockerfile with digest-pinned `FROM` and non-root `USER`). Works with a **local** [Ollama](https://ollama.ai/) instance or any **OpenAI-compatible remote API** (Groq, Cerebras, OpenRouter, etc.).
3. **Serve** — exposes the same tools as an [MCP server](https://modelcontextprotocol.io/) so Claude Desktop or any MCP client can call them.

**Local mode (default):** everything runs on your machine — no API keys, no data leaves your network.  
**Cloud mode:** set a single `api_key` config option to route LLM calls to Groq, Cerebras, OpenRouter, or any OpenAI-compatible endpoint. Useful when you don't have the RAM for a local model.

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
| **MCP server** | `src/mcp/server.py` | Expose tools to LLM clients (Claude Desktop, etc.) — thin wrappers only |
| **Orchestrator** | `src/core/orchestrator.py` | All business logic: coordinate scan → filter → prompt → provider |
| **Scanner adapters** | `src/adapters/trivy_scanner.py`, `json_file_scanner.py` | Run Trivy binary (Docker fallback) or read pre-generated JSON; extract image digest |
| **Provider adapters** | `src/adapters/ollama.py`, `openai_compatible.py` | `OllamaProvider` (local) and `OpenAICompatibleProvider` (Groq, Cerebras, OpenRouter, …) |
| **Config** | `src/utils/config.py` | Layered config: built-in defaults → user TOML → project TOML → env vars → CLI flags |
| **Tracing** | `src/utils/trace.py` | `get_logger()` + `setup_logging(verbose)` — structured debug output behind `-v` |
| **Utils** | `src/utils/prompts.py` | `load_prompt()` — LRU-cached `.md` file reader; overridable via `DOCKERPULSE_PROMPTS_DIR` |
| **Schema** | `src/schema/` | Pydantic v2 models — the only shared data contract |

**Rule**: no business logic in CLI or MCP layers. Both call `orchestrator.py` and only format / display the result.

---

### Scan pipeline

```
run_scan(scanner: Scanner, image: str) → ScanResult
  └─▶ scanner.scan(image)
        ├─ TrivyScanner     → subprocess trivy / docker fallback → parse JSON
        └─ JsonFileScanner  → file read → parse JSON
  └─▶ ScanResult(target, scanner="trivy", vulnerabilities=[...])
```

`ScanResult` and `Vulnerability` are Pydantic v2 models defined in `src/schema/vulnerability.py`.

---

### Heal pipeline

```
run_heal_stream(scan_result, provider, severities, fix_only, output_format)
  └─▶ filter_vulnerabilities(vulns, severities, fix_only)   # core/filter.py
        ├─ severity filter  (case-insensitive set membership)
        └─ fix_only filter  (drop where fixed_in is None)
  └─▶ _build_heal_prompt(target, filtered_vulns[:vuln_cap], digest=scan_result.digest)
        └─ plain-text CVE list: "- CVE-xxxx | pkg ver → fix | SEVERITY"
           + "Pinned reference: image@sha256:..." when digest is available
  └─▶ load_prompt(prompt_name)           # utils/prompts.py — LRU-cached
        └─ reads src/prompts/<name>.md
           ├─ heal_system.md     → --output plan  (default)
           ├─ heal_dockerfile.md → --output dockerfile
           └─ heal_commands.md   → --output commands
  └─▶ provider.stream_complete(system_prompt, user_prompt)
        └─ OllamaProvider: POST /v1/chat/completions (stream=True)
           yields tokens → CLI prints them as they arrive
```

The top **`vuln_cap`** vulnerabilities (default: 10, configurable via `[defaults] vuln_cap` or `DOCKERPULSE_VULN_CAP`) are sent to the LLM. The image digest is also included when available, so the generated Dockerfile pins `FROM` to a content-addressable reference (`image@sha256:...`).

---

### Scanner port

```python
# src/ports/scanner.py
class Scanner(ABC):
    @abstractmethod
    def scan(self, image: str) -> ScanResult: ...
```

Adding a new scanner (Grype, Snyk CLI, etc.) means creating `src/adapters/<name>_scanner.py`, subclassing `Scanner`, and adding one branch to `create_scanner()` in `src/core/factory.py`.

---

### Provider port

```python
# src/ports/ai_provider.py
class AIProvider(ABC):
    def complete(self, system_prompt, user_prompt) -> str: ...
    def stream_complete(self, system_prompt, user_prompt) -> Iterator[str]: ...
```

`OllamaProvider` (`src/adapters/ollama.py`) uses the OpenAI-compatible endpoint Ollama exposes at `/v1`. `OpenAICompatibleProvider` (`src/adapters/openai_compatible.py`) speaks the same protocol and works with Groq, Cerebras, OpenRouter, Together AI, Mistral, and any service that supports `/v1/chat/completions`.

The factory in `src/core/factory.py` routes to the right adapter: if `provider_api_key` is set in config, `OpenAICompatibleProvider` is used; otherwise `OllamaProvider`. Adding another provider means one new file in `src/adapters/`, zero changes elsewhere.

Error handling is centralised in each provider's `_wrap()` helper — `APIConnectionError`, `AuthenticationError`, `RateLimitError`, and `NotFoundError` become descriptive `RuntimeError` with actionable messages before reaching the CLI.

---

### Prompt system

Prompts are plain `.md` files in `src/prompts/`, loaded at runtime by `load_prompt(name)` (LRU-cached). To customise without touching source code:

```bash
DOCKERPULSE_PROMPTS_DIR=~/my-prompts dockerpulse heal python:3.8-slim
```

---

### MCP tools

`dockerpulse serve` starts a [FastMCP](https://github.com/jlowin/fastmcp) server over stdio. It exposes three tools:

| Tool | Description |
|---|---|
| `scan_image(image)` | Scan and return `ScanResult` as a dict |
| `heal_image(image, severity?, fix_only?, output_format?)` | AI-powered remediation plan |
| `get_image_history(image)` | `docker history --no-trunc` output |

MCP clients (Claude Desktop, Cursor, etc.) call these tools via the Model Context Protocol — an LLM can autonomously scan images and reason about the results without terminal interaction.

---

## Recipes

> Copy-paste any of these and you're done.

### 🔍 Audit an image before shipping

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

---

### 🎯 Focus only on what you can actually fix

```bash
dockerpulse scan python:3.8-slim --severity critical,high
```

Only CRITICAL and HIGH rows are shown — same scan, filtered table.

---

### 🤖 Stream a remediation plan — local Ollama

```bash
dockerpulse heal python:3.8-slim
```
```
Scanning python:3.8-slim...
Sending 233 vulnerabilities to LLM...

## Remediation Plan

### 1. Update base image
Switch from python:3.8-slim to python:3.12-slim. This alone resolves
the majority of CRITICAL findings as most originate in glibc / openssl
bundled in the Debian Bullseye layer...
```

---

### 🌐 Use a remote LLM (Groq, Cerebras, OpenRouter)

No local GPU or RAM? Point DockerPulse at any OpenAI-compatible API with a one-time config:

```toml
# ~/.config/dockerpulse/config.toml
[provider]
base_url = "https://api.groq.com/openai/v1"
api_key  = "gsk_..."         # free tier: console.groq.com

[defaults]
model = "llama-3.3-70b-versatile"
```

Then run the exact same commands — no other changes needed:

```bash
dockerpulse heal python:3.8-slim --output dockerfile
dockerpulse doctor   # ✅ provider Groq (https://api.groq.com/openai/v1)
```

Supported providers (any service speaking `/v1/chat/completions`):
- **Groq** — `api.groq.com/openai/v1` (free tier, fast inference)
- **Cerebras** — `api.cerebras.ai/v1` (free tier)
- **OpenRouter** — `openrouter.ai/api/v1` (pay-per-token, many models)
- **Together AI, Mistral, self-hosted vLLM** — same pattern

---

### ⚡ Skip noise — only CVEs with a patch available

```bash
dockerpulse heal python:3.8-slim --severity critical,high --fix-only
```
```
39 of 233 match filters (CRITICAL,HIGH + has fix)
Sending 39 vulnerabilities to LLM...
```

---

### 🐳 Generate a hardened Dockerfile (ready to build)

```bash
dockerpulse heal python:3.8-slim \
  --severity critical,high \
  --fix-only \
  --output dockerfile \
  --save Dockerfile.hardened
```
```dockerfile
FROM python:3.8-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    libexpat1=2.5.0-1+deb12u2 \
    libgnutls30=3.7.9-2+deb12u5 \
    libssl3=3.0.13-1 \
    zlib1g=1:1.2.13-1+b1 \
    && rm -rf /var/lib/apt/lists/*
USER nobody
```
`Dockerfile.hardened` written — ready to `docker build`.

---

### 🔧 Generate shell patch commands instead

```bash
dockerpulse heal python:3.8-slim --output commands --fix-only
```
```bash
# apt (Debian/Ubuntu)
apt-get update && apt-get install -y \
  libexpat1=2.5.0-1+deb12u2 \
  libssl3=3.0.13-1 \
  zlib1g=1:1.2.13-1+b1

# Restart affected services after patching
systemctl restart openssl-services
```

---

### 🏥 Diagnose your local setup in one command

```bash
dockerpulse doctor
```
```
# Local Ollama:
✅ trivy    Trivy (version 0.64.1) at /usr/local/bin/trivy
✅ ollama   running at http://localhost:11434
   Models:  deepseek-coder:6.7b, llama3:latest

# External provider:
✅ trivy    Trivy (version 0.64.1) at /usr/local/bin/trivy
✅ provider Groq (https://api.groq.com/openai/v1)  key: gsk_****
```

---

### 🧠 Swap the model on the fly

```bash
dockerpulse heal nginx:latest --model llama3:latest
dockerpulse heal nginx:latest --model codellama:13b
```

Any model available in `ollama list` works.

---

### 🔌 Use it from Claude Desktop (MCP — native install)

```bash
dockerpulse serve
```

Add to `claude_desktop_config.json`:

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

Then just ask Claude: _"Scan nginx:latest for vulnerabilities"_ — no terminal needed.

> **Using the Docker stack instead?** The MCP SSE server starts automatically with `make stack-up`.
> Connect your client to `http://localhost:8000/sse` — no local Python install required.

---

### 🛠️ Handy make targets

```bash
# Stack (containerised — for end-users)
make stack-up                # build & start full stack (Ollama + MCP server)
make stack-down              # stop containers
make stack-logs              # follow logs
make stack-restart           # rebuild dockerpulse after code changes

# Native CLI (requires local Python + Trivy + Ollama)
make doctor                  # check dependencies
make scan IMAGE=nginx:latest # scan an image
make scan IMAGE=nginx:latest SEVERITY=critical
make heal IMAGE=nginx:latest # streaming remediation plan
make heal-dockerfile         # save Dockerfile.hardened
make heal-commands           # generate shell patch commands

# Development
make test                    # run all unit tests
make ci                      # lint + format-check + tests
```

---

### 🚦 Use it as a GitHub Action — block PRs on CRITICAL CVEs

```yaml
# .github/workflows/security.yml
steps:
  - name: Scan image
    uses: erasmo-dominguez-stuff/docker-pulse@main
    with:
      image: python:3.8-slim
      severity: critical,high
      fail-on: CRITICAL          # workflow fails if any CRITICAL CVE is found
```

Results are automatically posted to the **job summary**. The raw Trivy JSON is available via the `trivy-json` output for upload as an artifact. For `heal` (LLM-powered patch generation), point the action at a self-hosted runner with Ollama running, or pass `ollama-url` to an external endpoint stored as a secret.

See [examples/workflows/ci-scan.yml](examples/workflows/ci-scan.yml) for all four usage patterns.

---

## Quick Start — zero install (Docker Compose)

The only thing you need on your machine is **Docker**. No Python, no Trivy, no Ollama.

```bash
# 1. Clone the repo
git clone https://github.com/erasmo-dominguez-stuff/docker-pulse
cd docker-pulse

# 2. (Optional) configure model and port, then start the full stack
cp .env.example .env      # edit OLLAMA_MODEL or DOCKERPULSE_PORT if needed
make stack-up             # builds image, pulls model automatically, starts all services
```

`make stack-up` starts three services:
- **ollama** — LLM backend; downloaded models persist across restarts in a Docker volume
- **ollama-pull** — one-shot init container that pulls the configured model (no-op on subsequent starts)
- **dockerpulse** — MCP server reachable at **`http://localhost:8000/sse`** (SSE transport)

Once the stack is up, use the `./dp` CLI wrapper for one-shot commands:

```bash
./dp doctor                                                       # verify the stack is healthy
./dp scan python:3.8-slim                                        # CVE table
./dp scan nginx:latest --severity critical,high
./dp heal python:3.8-slim --severity critical,high --output dockerfile
./dp heal nginx:latest --fix-only --output commands
```

`./dp` runs `docker compose run --rm --no-deps dockerpulse <args>` — it reuses the already-running
Ollama sidecar without restarting it, so every invocation is fast.

> **GPU (Ollama)**: see the commented-out `deploy` block in [docker-compose.yml](docker-compose.yml)
> to enable NVIDIA GPU pass-through.

### Connecting an MCP client (Claude Desktop / Cursor / …)

With the stack running, point your MCP client at the **SSE endpoint**:

```
http://localhost:8000/sse
```

Claude Desktop (`claude_desktop_config.json`):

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

### Useful make targets for the stack

```bash
make stack-up       # build & start (Ollama + model pull + MCP server)
make stack-down     # stop and remove containers (volumes kept)
make stack-logs     # follow live logs
make stack-ps       # show container status
make stack-restart  # rebuild and restart only dockerpulse (after a code change)
```

---

## Requirements (native install)

> Skip this section if you are using the Docker Compose setup above.

| Dependency | Install |
|---|---|
| Python ≥ 3.11 | <https://python.org> |
| Trivy (recommended) | `brew install trivy` or [docs](https://aquasecurity.github.io/trivy/latest/getting-started/installation/) |
| Docker (fallback if no Trivy) | <https://docs.docker.com/get-docker/> |
| Ollama + a model **or** an API key | Local: `brew install ollama && ollama pull deepseek-coder:6.7b` · Cloud: set `api_key` in `~/.config/dockerpulse/config.toml` |

> **No Trivy?** If only Docker is installed, DockerPulse falls back to running `aquasec/trivy` in a container automatically.

---

## Installation (native)

```bash
git clone https://github.com/erasmo-dominguez-stuff/docker-pulse
cd docker-pulse
pip install -e '.[dev]'
```

---

## Usage

### Check your setup
```bash
dockerpulse doctor
```

### Scan an image
```bash
dockerpulse scan nginx:latest
dockerpulse scan python:3.8-slim
```

### Get a remediation plan (streams output)
```bash
dockerpulse heal python:3.8-slim
dockerpulse heal python:3.8-slim --model llama3:latest
```

### Start the MCP server
```bash
dockerpulse serve
```

---

## Configuration

DockerPulse uses a **layered config system** — each layer overrides the one below.

**Priority (highest → lowest):**
1. CLI flags (`--model`, `--severity`, etc.)
2. Environment variables (`DOCKERPULSE_*`)
3. Project config (`.dockerpulse.toml` in the current or any parent directory)
4. User config (`~/.config/dockerpulse/config.toml`)
5. Built-in defaults

### Config file format

```toml
[defaults]
model    = "deepseek-coder:6.7b"  # model name (local Ollama or remote)
severity = "critical,high"        # filter: critical, high, medium, low
fix_only = false                   # only include CVEs with a known fix
vuln_cap = 10                      # max CVEs sent to the LLM per request

[ollama]
base_url = "http://localhost:11434/v1"

[provider]
# Uncomment to use an external OpenAI-compatible API instead of Ollama.
# When api_key is set the Ollama check is skipped entirely.
# base_url = "https://api.groq.com/openai/v1"   # Groq (free tier)
# base_url = "https://api.cerebras.ai/v1"       # Cerebras (free tier)
# base_url = "https://openrouter.ai/api/v1"     # OpenRouter
# api_key  = "your_api_key_here"

[server]
port = 8000
```

Place this file at `~/.config/dockerpulse/config.toml` (user-wide) or `.dockerpulse.toml` in your project root (per-project overrides).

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

### Customising prompts

Prompts are plain Markdown files in `src/prompts/`. To override without touching source code:

```bash
cp src/prompts/heal_dockerfile.md ~/my-prompts/heal_dockerfile.md
# edit to taste
DOCKERPULSE_PROMPTS_DIR=~/my-prompts dockerpulse heal python:3.8-slim --output dockerfile
```

The three built-in prompts are:
- `heal_system.md` — plain remediation plan (`--output plan`, default)
- `heal_dockerfile.md` — hardened Dockerfile with digest-pinned `FROM` + `USER nobody` (`--output dockerfile`)
- `heal_commands.md` — shell patch commands (`--output commands`)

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
│   │   ├── scanner.py               # Scanner ABC — scan(image) → ScanResult
│   │   └── ai_provider.py           # AIProvider ABC — complete() + stream_complete()
│   ├── adapters/
│   │   ├── trivy_scanner.py         # Trivy binary + Docker fallback; extracts image digest
│   │   ├── json_file_scanner.py     # Reads pre-generated Trivy JSON from disk
│   │   ├── trivy_parser.py          # Trivy JSON → ScanResult (digest from RepoDigests metadata)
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
│   ├── test_adapters.py             # TrivyScanner, JsonFileScanner, parser, digest, DockerHistory
│   ├── test_config.py               # DockerPulseConfig, env vars, layered loading, sample config
│   ├── test_core.py                 # orchestrator, filter, factory, digest propagation
│   ├── test_mcp_server.py           # MCP tool delegation
│   ├── test_ollama.py               # OllamaProvider
│   ├── test_openai_compatible.py    # OpenAICompatibleProvider, provider name detection, factory routing
│   └── test_prompts.py              # load_prompt()
├── examples/dirty/Dockerfile        # Intentionally insecure image for testing
├── pyproject.toml
└── CONTRIBUTING.md
```

---

## Development

### Option A — Dev Container (recommended, zero local setup)

Open the repo in VS Code, then press **Ctrl/Cmd+Shift+P → Dev Containers: Reopen in Container**.

The dev container:
- Builds the DockerPulse image with all dev dependencies pre-installed
- Mounts the Docker socket so Trivy scans work out of the box
- Sets `OLLAMA_BASE_URL=http://host.docker.internal:11434` — point Ollama at your host machine
- Installs the Python + Ruff VS Code extensions and configures format-on-save
- Runs `pip install -e '.[dev]'` automatically on first open

Start Ollama on your host (`ollama serve`) before opening the container, or run
`make stack-up` to start the full Compose stack and change `OLLAMA_BASE_URL` to
`http://ollama:11434/v1` inside the container.

### Option B — Native install

```bash
pip install -e '.[dev]'
dockerpulse doctor   # verify setup
```

### Running tests and lint

```bash
make test            # pytest tests/unit/ -v
make lint            # ruff check src tests
make ci              # lint + format-check + tests in one shot
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add new providers, new CLI commands, or new MCP tools.

---

## Landscape & Honest Comparison

DockerPulse is a local-first, open-source **AI remediation layer** on top of Trivy. It is not a full security platform — there is no dashboard, no policy engine, no registry integration. Here is an honest comparison with the main alternatives:

| Feature | DockerPulse | Docker Scout | Snyk Container | Grype (Anchore) | Trivy (standalone) |
|---|:---:|:---:|:---:|:---:|:---:|
| **CVE scanning** | ✅ via Trivy | ✅ | ✅ | ✅ | ✅ |
| **AI remediation** | ✅ streaming | ⚠️ static tips | ✅ DeepCode AI | ❌ | ❌ |
| **Runs fully local — no cloud** | ✅ | ❌ | ❌ | ✅ | ✅ |
| **Local LLM support** | ✅ Ollama | ❌ | ❌ | ❌ | ❌ |
| **Cloud LLM support** | ✅ Groq / Cerebras / OpenRouter | ❌ | ❌ | ❌ | ❌ |
| **Multiple output formats** | ✅ plan / Dockerfile / commands | ❌ | ❌ | ❌ | ❌ |
| **Custom prompts** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **MCP server (AI agent integration)** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **Pluggable scanner/LLM architecture** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **SBOM generation** | ❌ | ✅ | ✅ | ✅ via Syft | ✅ |
| **IaC / Dockerfile linting** | ❌ | ❌ | ✅ | ❌ | ✅ |
| **Secret scanning** | ❌ | ❌ | ✅ | ❌ | ✅ |
| **Registry webhook / auto-scan** | ❌ | ✅ Docker Hub | ✅ | ❌ | ❌ |
| **GUI / Dashboard** | ❌ | ✅ | ✅ | ❌ | ❌ |
| **Auto PR with fix** | ❌ | ❌ | ✅ | ❌ | ❌ |
| **Policy as code** | ❌ | ✅ | ✅ | ❌ | ✅ |
| **Open source / self-hosted** | ✅ | ⚠️ CLI only | ❌ | ✅ | ✅ |
| **Price** | Free | Freemium + paid | Freemium + paid | Free | Free |

Legend: ✅ fully supported · ⚠️ partial · ❌ not available

**Where DockerPulse wins:** local *or* cloud LLM remediation with streaming output, MCP agent integration, custom prompts, and a pluggable scanner/provider architecture. Run fully offline with Ollama for maximum privacy, or point at Groq / Cerebras with one config line for low-resource machines.

**Where DockerPulse loses:** no SBOM, no IaC/secret scanning, no dashboard, no registry webhooks, no PR generation, no compliance reporting. For those needs, Trivy (scanner) + Snyk (remediation + PRs) is a proven combination. DockerPulse and Trivy standalone are complementary, not competing.

---

## Features to build — competitive gaps

Features that exist in the market but not in DockerPulse yet, ordered by strategic value:

| Priority | Feature | Why it matters | Effort |
|---|---|---|---|
| 🔴 High | **RAG + real-time CVE enrichment** | LLM gets live NVD / GHSA / OSV data → less hallucination, better plans. Full proposal: [docs/rag-architecture.md](docs/rag-architecture.md) | M |
| 🔴 High | **SBOM generation** (CycloneDX / SPDX) | Required by EU CRA, US EO 14028, most enterprise procurement | S |
| 🔴 High | **Grype adapter** | Second scanner; better SBOM integration than Trivy | S |
| ✅ Done | **OpenAI-compatible provider** | Groq, Cerebras, OpenRouter, any `/v1/chat/completions` endpoint — one config key | — |
| 🟡 Medium | **IaC linting adapter** | Expose Trivy's `--scanners config` — Dockerfile + compose security | S |
| 🟡 Medium | **Image diff** | Compare security posture between `nginx:1.24` and `nginx:1.26` | M |
| 🟡 Medium | **Scan history** (SQLite) | Track CVE count trends per image over time | M |
| 🟠 Medium-low | **Auto PR generation** | Open a GitHub PR with the hardened Dockerfile after `heal` | L |
| 🟠 Medium-low | **Secret scanning adapter** | Surface Trivy's `--scanners secret` output with LLM triage | S |
| 🟠 Medium-low | **Policy as code** (OPA/Rego) | Enforce thresholds in CI without writing custom YAML | L |
| ⚪ Low | **VS Code / Cursor extension** | Right-click Scan from Dockerfile | L |
| ⚪ Low | **Compliance mapping** | Map CVEs to SOC2 / PCI-DSS / ISO 27001 controls | L |

Effort: S = days · M = 1-2 weeks · L = sprint+

### Where to double down — already unique

- **MCP server**: no scanner competitor has native MCP. As agentic AI workflows become standard, this is a structural moat worth investing in (RAG-powered tools, multi-step agent scans).
- **Local OR cloud LLM + custom prompts**: privacy-sensitive industries (finance, healthcare, defence) can run entirely on-premises with Ollama. Teams without a local GPU can use Groq, Cerebras, or OpenRouter with a single config option. Either way, the system prompt is fully under your control.
- **Pluggable architecture**: when a new scanner (Grype, Snyk CLI) or model (Llama 4, Gemma 3, Mistral) ships, adopting it takes one adapter file and one factory line — competitors require configuration changes across their entire platform.

---

## Roadmap

- [x] `scan` — CVE table with Trivy
- [x] `heal` — streaming LLM remediation plan (plan / Dockerfile / commands)
- [x] `doctor` — dependency checker
- [x] MCP server — 3 tools: `scan_image`, `heal_image`, `get_image_history`
- [x] Hexagonal architecture — pluggable `Scanner` and `AIProvider` ports
- [x] GitHub Actions — reusable workflow (`fail-on` threshold, job summary, artifact upload)
- [ ] RAG + CVE enrichment — real-time NVD/GHSA context (see [docs/rag-architecture.md](docs/rag-architecture.md))
- [ ] SBOM generation — CycloneDX / SPDX
- [ ] Grype adapter — second scanner source
- [ ] OpenAI / Anthropic provider
- [ ] Scan history — SQLite persistence per image
- [ ] Auto PR generation — GitHub PR with hardened Dockerfile
- [ ] `diff` — compare security posture between image versions

---

## License

MIT

