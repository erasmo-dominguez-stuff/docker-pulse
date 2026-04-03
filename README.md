# DockerPulse

> AI-powered CLI to scan Docker images for vulnerabilities and generate actionable remediation plans — fully local, no cloud required.

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## What it does

DockerPulse follows a **Scan → Enrich → Heal** loop:

1. **Scan** — runs [Trivy](https://aquasecurity.github.io/trivy/) against any Docker image and presents a colour-coded CVE table.
2. **Heal** — sends the findings to a local LLM via [Ollama](https://ollama.ai/) and **streams** a concrete remediation plan (base-image upgrades, package pins, Dockerfile changes).
3. **Serve** — exposes the same tools as an [MCP server](https://modelcontextprotocol.io/) so Claude Desktop or any MCP client can call them.

Everything runs on your machine. No telemetry, no API keys, no data leaves your network.

---

## Requirements

| Dependency | Install |
|---|---|
| Python ≥ 3.11 | <https://python.org> |
| Trivy (recommended) | `brew install trivy` or [docs](https://aquasecurity.github.io/trivy/latest/getting-started/installation/) |
| Docker (fallback if no Trivy) | <https://docs.docker.com/get-docker/> |
| Ollama + a model | `brew install ollama && ollama pull deepseek-coder:6.7b` |

> **No Trivy?** If only Docker is installed, DockerPulse falls back to running `aquasec/trivy` in a container automatically.

---

## Installation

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

```bash
# Run tests
pytest

# Lint
ruff check src tests

# Format check
ruff format --check src tests
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add new providers, new CLI commands, or new MCP tools.

---

## Roadmap

- [x] `scan` — CVE table with Trivy
- [x] `heal` — streaming LLM remediation plan
- [x] `doctor` — dependency checker
- [x] MCP server
- [ ] `harden` — Dockerfile best-practice linter
- [ ] `optimize` — multi-stage build suggester
- [ ] OpenAI / Anthropic provider (as alternative to Ollama)
- [ ] GitHub Actions integration

---

## License

MIT

