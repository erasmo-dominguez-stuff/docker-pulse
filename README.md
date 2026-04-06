# DockerPulse

> AI-powered CLI to scan Docker images for vulnerabilities and generate actionable remediation plans — fully local, no cloud required.

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-120%20passed-brightgreen.svg)]()
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

---

## What it does

DockerPulse follows a **Scan → Enrich → Heal** loop:

1. **Scan** — runs [Trivy](https://aquasecurity.github.io/trivy/) against any Docker image and presents a colour-coded CVE table.
2. **Heal** — sends the findings to a local LLM via [Ollama](https://ollama.ai/) and **streams** a concrete remediation plan (base-image upgrades, package pins, Dockerfile changes).
3. **Serve** — exposes the same tools as an [MCP server](https://modelcontextprotocol.io/) so Claude Desktop or any MCP client can call them.

Everything runs on your machine. No telemetry, no API keys, no data leaves your network.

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
                   │ core/trivy.py  providers/ollama.py                       │
                   │    │                  │                                  │
                   │    ▼                  ▼                                  │
                   │  [Trivy binary]   [Ollama HTTP API]                      │
                   └──────────────────────────────────────────────────────────┘
```

### Layer responsibilities

| Layer | Path | Responsibility |
|---|---|---|
| **CLI** | `src/cli/main.py` | Parse arguments, render Rich tables/spinners, stream output to terminal |
| **MCP server** | `src/mcp/server.py` | Expose tools to LLM clients (Claude Desktop, etc.) — thin wrappers only |
| **Orchestrator** | `src/core/orchestrator.py` | All business logic: coordinate scan → filter → prompt → provider |
| **Trivy wrapper** | `src/core/trivy.py` | Run Trivy as a subprocess; native binary or Docker fallback |
| **Providers** | `src/providers/` | Abstract LLM interface; Ollama implementation today, extensible |
| **Utils** | `src/utils/` | Stateless helpers: JSON parser, prompt loader, vulnerability filter |
| **Schema** | `src/schema/` | Pydantic v2 models — the only shared data contract |

**Rule**: no business logic in CLI or MCP layers. Both call `orchestrator.py` and only format / display the result.

---

### Scan pipeline

```
run_scan(image)
  └─▶ run_trivy_scan(image)          # core/trivy.py
        ├─ shutil.which("trivy")  → subprocess ["trivy", "image", "--format", "json"]
        └─ fallback: docker run aquasec/trivy image --format json
  └─▶ parse_trivy_json(raw, target)  # utils/parser.py
        └─ walks Results[].Vulnerabilities[] → list[Vulnerability]
  └─▶ ScanResult(target, scanner="trivy", vulnerabilities=[...])
```

`ScanResult` and `Vulnerability` are Pydantic v2 models defined in `src/schema/vulnerability.py`. Field names map 1:1 to Trivy's JSON output — never rename them.

---

### Heal pipeline

```
run_heal_stream(scan_result, provider, severities, fix_only, output_format)
  └─▶ filter_vulnerabilities(vulns, severities, fix_only)   # utils/filter.py
        ├─ severity filter  (case-insensitive set membership)
        └─ fix_only filter  (drop where fixed_in is None)
  └─▶ _build_heal_prompt(target, filtered_vulns[:20])
        └─ plain-text CVE list: "- CVE-xxxx | pkg ver → fix | SEVERITY"
  └─▶ load_prompt(prompt_name)           # utils/prompts.py — LRU-cached file read
        └─ reads src/prompts/<name>.md
           ├─ heal_system.md    → --output plan  (default)
           ├─ heal_dockerfile.md → --output dockerfile
           └─ heal_commands.md  → --output commands
  └─▶ provider.stream_complete(system_prompt, user_prompt)
        └─ Ollama: POST /v1/chat/completions (stream=True)
           yields tokens → CLI prints them as they arrive
```

The **top 20** vulnerabilities are sent to the LLM — enough signal for a meaningful plan while keeping prompt size manageable.

---

### Provider abstraction

```python
# src/providers/base.py
class AIProvider(ABC):
    def complete(self, system_prompt, user_prompt) -> str: ...
    def stream_complete(self, system_prompt, user_prompt) -> Iterator[str]: ...
```

`OllamaProvider` uses the **OpenAI-compatible** endpoint Ollama exposes at `/v1`. Adding a new provider (OpenAI, Anthropic, LM Studio…) means creating `src/providers/<name>.py`, subclassing `AIProvider`, and wiring it up in `src/cli/main.py`.

Error handling is centralised in `_wrap()` inside `ollama.py` — `APIConnectionError` and `NotFoundError` are converted to descriptive `RuntimeError` with actionable messages before they reach the CLI layer.

---

### Prompt system

Prompts are plain `.md` files in `src/prompts/`. They are loaded at runtime by `load_prompt(name)` (LRU-cached, so the file is read only once per process). The system prompt sets the output format; the user prompt is always the CVE list built by `_build_heal_prompt()`.

To customise prompts without touching source code, set `DOCKERPULSE_PROMPTS_DIR` to a directory of your own `.md` files.

---

### MCP server

`dockerpulse serve` starts a [FastMCP](https://github.com/jlowin/fastmcp) server over stdio. It exposes two tools:

| Tool | Description |
|---|---|
| `trivy_scan(image)` | Full scan — returns `ScanResult.model_dump()` |
| `get_image_history(image)` | Returns `docker history` output for an image |

MCP clients (Claude Desktop, Cursor, etc.) call these tools via the Model Context Protocol, which means an LLM can autonomously scan images and reason about the results without any terminal interaction.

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

### 🤖 Stream a remediation plan from your local LLM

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
✅ trivy    Trivy (version 0.64.1) at /usr/local/bin/trivy
✅ ollama   running at http://localhost:11434
   Models:  deepseek-coder:6.7b, llama3:latest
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
| Ollama + a model | `brew install ollama && ollama pull deepseek-coder:6.7b` |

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

All configuration is through environment variables — no config file required.

| Variable | Default | Description |
|---|---|---|
| `OLLAMA_BASE_URL` | `http://localhost:11434/v1` | Ollama API endpoint |
| `DOCKERPULSE_PROMPTS_DIR` | built-in `src/prompts/` | Path to a directory of custom `.md` prompt files |

### Customising prompts

Prompts are plain Markdown files in `src/prompts/`. To override without changing source code:

```bash
cp src/prompts/heal_system.md ~/my-prompts/heal_system.md
# edit to taste
DOCKERPULSE_PROMPTS_DIR=~/my-prompts dockerpulse heal python:3.8-slim
```

---

## Project structure

```
docker-pulse/
├── src/
│   ├── cli/main.py           # Typer CLI (scan, heal, serve, doctor)
│   ├── core/
│   │   ├── trivy.py          # Trivy subprocess wrapper (native + Docker fallback)
│   │   └── orchestrator.py   # Scan → Enrich → Heal loop
│   ├── mcp/server.py         # FastMCP server (trivy_scan, get_image_history)
│   ├── prompts/              # LLM prompt templates (Markdown, one file per prompt)
│   ├── providers/
│   │   ├── base.py           # AIProvider ABC (complete + stream_complete)
│   │   └── ollama.py         # Ollama implementation
│   ├── schema/vulnerability.py  # Pydantic models (Vulnerability, ScanResult)
│   └── utils/
│       ├── parser.py         # Trivy JSON → ScanResult
│       └── prompts.py        # Prompt loader (file-based, LRU-cached)
├── tests/unit/               # Pytest unit tests (TDD)
├── examples/dirty/Dockerfile # Intentionally insecure image for testing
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

## Roadmap

- [x] `scan` — CVE table with Trivy
- [x] `heal` — streaming LLM remediation plan
- [x] `doctor` — dependency checker
- [x] MCP server
- [x] GitHub Actions — reusable workflow action (`fail-on` threshold, job summary, artifact upload)
- [ ] `harden` — Dockerfile best-practice linter
- [ ] `optimize` — multi-stage build suggester
- [ ] OpenAI / Anthropic provider (as alternative to Ollama)

---

## License

MIT

