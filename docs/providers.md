# Providers

DockerPulse supports two modes: **local** (Ollama) and **cloud** (any OpenAI-compatible API). The switch is transparent — the same `heal` and `scan` commands work regardless of which provider is active.

---

## Local mode — Ollama (default)

No API key required. Everything runs on your machine; no data leaves your network.

### Setup

```bash
brew install ollama                    # macOS
ollama pull deepseek-coder:6.7b        # recommended default
ollama serve                           # start the server (if not already running)
```

`deepseek-coder:6.7b` is the default model. It is a good balance of speed and quality for Dockerfile and package remediation tasks. Other models that work well:

| Model | Size | Notes |
|---|---|---|
| `deepseek-coder:6.7b` | ~4 GB | Default — fast, focused on code |
| `codellama:13b` | ~8 GB | Better reasoning, slower |
| `llama3:8b` | ~5 GB | Good general-purpose |
| `mistral:7b` | ~4 GB | Good quality, fast |

Run `ollama list` to see your locally available models.

### Config

```toml
# ~/.config/dockerpulse/config.toml
[defaults]
model = "deepseek-coder:6.7b"

[ollama]
base_url = "http://localhost:11434/v1"  # default — usually no need to change
```

Or with an env var:

```bash
DOCKERPULSE_MODEL=llama3:8b dockerpulse heal python:3.8-slim
```

### Docker Compose (Ollama in a container)

`make stack-up` starts Ollama in a container alongside DockerPulse. The model is pulled automatically on first start and persisted in a Docker volume (`ollama_models`). GPU pass-through is supported — uncomment the `deploy` block in `docker-compose.yml`.

---

## Cloud mode — OpenAI-compatible APIs

Set `provider.api_key` in your config (or `DOCKERPULSE_API_KEY`) to route LLM calls to any service that speaks `/v1/chat/completions`. The local Ollama check is skipped entirely.

### Groq (recommended for free tier — fastest inference)

```toml
# ~/.config/dockerpulse/config.toml
[provider]
base_url = "https://api.groq.com/openai/v1"
api_key  = "gsk_…"

[defaults]
model = "llama-3.3-70b-versatile"      # or: mixtral-8x7b-32768, gemma2-9b-it
```

Get a free API key at <https://console.groq.com>.

### Cerebras

```toml
[provider]
base_url = "https://api.cerebras.ai/v1"
api_key  = "csk_…"

[defaults]
model = "llama3.1-70b"
```

Free tier at <https://cloud.cerebras.ai>.

### OpenRouter (access 200+ models)

```toml
[provider]
base_url = "https://openrouter.ai/api/v1"
api_key  = "sk-or-…"

[defaults]
model = "meta-llama/llama-3.3-70b-instruct"
```

Free credits at <https://openrouter.ai>. OpenRouter exposes every major model under a single key.

### Together AI

```toml
[provider]
base_url = "https://api.together.xyz/v1"
api_key  = "…"

[defaults]
model = "meta-llama/Llama-3-70b-chat-hf"
```

### Mistral

```toml
[provider]
base_url = "https://api.mistral.ai/v1"
api_key  = "…"

[defaults]
model = "mistral-large-latest"
```

### Self-hosted vLLM

```toml
[provider]
base_url = "http://my-gpu-server:8000/v1"
api_key  = "none"        # vLLM accepts any non-empty string

[defaults]
model = "meta-llama/Llama-3-8B-Instruct"
```

Any server that exposes the OpenAI `/v1/chat/completions` endpoint with streaming support works.

---

## Environment variables

For CI/CD or ephemeral environments, pass provider config as env vars (no TOML file needed):

```bash
DOCKERPULSE_API_KEY=gsk_… \
DOCKERPULSE_PROVIDER_URL=https://api.groq.com/openai/v1 \
DOCKERPULSE_MODEL=llama-3.3-70b-versatile \
dockerpulse heal python:3.8-slim --output dockerfile
```

---

## Verifying your setup

```bash
dockerpulse doctor
```

Expected output for cloud mode:

```
✅ trivy    Trivy (version 0.64.1)
✅ provider Groq (https://api.groq.com/openai/v1)  key: gsk_***
```

Expected output for local mode:

```
✅ trivy    Trivy (version 0.64.1)
✅ ollama   model deepseek-coder:6.7b — ready
```

---

## How provider routing works

`create_provider()` in `src/core/factory.py` checks a single condition:

```python
if api_key:
    return OpenAICompatibleProvider(model, base_url, api_key)
else:
    return OllamaProvider(model, ollama_base_url)
```

Both implement the same `AIProvider` port interface (`complete()` + `stream_complete()`). The orchestrator, CLI, and MCP server are completely unaware of which is active.

See [architecture.md](architecture.md) for the full diagram.
