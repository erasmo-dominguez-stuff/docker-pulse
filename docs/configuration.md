# Configuration Reference

DockerPulse uses a **layered config system** — each layer overrides the one below it. Only the keys you explicitly set in a layer take effect; the rest inherit from the layer beneath.

```
① CLI flags  →  ② env vars  →  ③ project .dockerpulse.toml  →  ④ user config.toml  →  ⑤ built-in defaults
   (highest)                                                                              (lowest)
```

---

## Config file format

Two locations are supported, merged in priority order:

| File | Scope |
|---|---|
| `~/.config/dockerpulse/config.toml` | User-wide — your personal defaults |
| `.dockerpulse.toml` (CWD or any parent) | Per-project — committed to the repo |

```toml
[defaults]
model    = "deepseek-coder:6.7b"      # model name (Ollama local or remote)
severity = "critical,high"            # filter: critical, high, medium, low (comma-separated)
fix_only = false                      # only include CVEs that have a known fix
vuln_cap = 10                         # max CVEs sent to the LLM per request
temperature = 0.1                     # sampling temperature (lower = more deterministic)

[ollama]
base_url = "http://localhost:11434/v1"

[provider]
# Uncomment to use an external OpenAI-compatible API instead of Ollama.
# When api_key is set, the local Ollama check is skipped entirely.
# base_url = "https://api.groq.com/openai/v1"   # Groq (free tier)
# base_url = "https://api.cerebras.ai/v1"       # Cerebras (free tier)
# base_url = "https://openrouter.ai/api/v1"     # OpenRouter
# api_key  = "your_api_key_here"

[server]
port = 8000
```

Generate a commented sample config:

```bash
dockerpulse doctor --sample-config   # prints to stdout
dockerpulse doctor --sample-config > ~/.config/dockerpulse/config.toml
```

---

## Environment variables

Environment variables override both TOML files. Useful for CI/CD or Docker deployments.

| Variable | Default | Description |
|---|---|---|
| `DOCKERPULSE_MODEL` | `deepseek-coder:6.7b` | Model name (any Ollama or remote model) |
| `DOCKERPULSE_SEVERITY` | all | Comma-separated severity filter |
| `DOCKERPULSE_FIX_ONLY` | `false` | Only include CVEs that have a known fix |
| `DOCKERPULSE_VULN_CAP` | `10` | Max CVEs sent to the LLM per request |
| `DOCKERPULSE_TEMPERATURE` | `0.1` | Sampling temperature sent with every LLM request |
| `OLLAMA_BASE_URL` | `http://localhost:11434/v1` | Ollama endpoint |
| `DOCKERPULSE_API_KEY` | — | External provider API key |
| `DOCKERPULSE_PROVIDER_URL` | — | External provider base URL |
| `DOCKERPULSE_PROMPTS_DIR` | `src/prompts/` | Path to custom `.md` prompt files |
| `DOCKERPULSE_PORT` | `8000` | MCP SSE server port |

---

## All options

### `[defaults]`

| Key | Type | Default | Description |
|---|---|---|---|
| `model` | string | `deepseek-coder:6.7b` | LLM model name sent to the provider |
| `severity` | string | `""` (all) | Comma-separated severity levels to include |
| `fix_only` | bool | `false` | Exclude CVEs with no fix available |
| `vuln_cap` | int | `10` | Maximum CVEs forwarded to the LLM — prevents token overflow |
| `temperature` | float | `0.1` | Sampling temperature sent to the provider. Low values keep version pins and Dockerfile directives stable between runs. Some cloud models reject a non-default value; if the provider returns a 400, use a different model |

### `[ollama]`

| Key | Type | Default | Description |
|---|---|---|---|
| `base_url` | string | `http://localhost:11434/v1` | Local Ollama API endpoint |

### `[provider]`

Only used when routing to an external (cloud) LLM. When `api_key` is set, `OllamaProvider` is bypassed entirely.

| Key | Type | Default | Description |
|---|---|---|---|
| `base_url` | string | — | Provider API base URL |
| `api_key` | string | — | Authentication token (never logged) |

### `[server]`

| Key | Type | Default | Description |
|---|---|---|---|
| `port` | int | `8000` | Port for the MCP SSE transport |

---

## Provider routing logic

```
api_key set?
  Yes → OpenAICompatibleProvider(base_url, api_key)
  No  → OllamaProvider(ollama.base_url)
```

`dockerpulse doctor` shows which provider and model are active. See [providers.md](providers.md) for the full guide.

---

## Customising prompts

Prompts are plain Markdown files in `src/prompts/`. Override at runtime without touching source code:

```bash
cp src/prompts/heal_dockerfile.md ~/my-prompts/heal_dockerfile.md
# edit to taste
DOCKERPULSE_PROMPTS_DIR=~/my-prompts/ dockerpulse heal python:3.8-slim --output dockerfile
```

The three built-in prompts:

| File | `--output` value | What the LLM generates |
|---|---|---|
| `heal_system.md` | `plan` (default) | Prioritised remediation plan in prose |
| `heal_dockerfile.md` | `dockerfile` | Hardened Dockerfile with digest-pinned `FROM` + `USER nobody` |
| `heal_commands.md` | `commands` | Shell commands to apply the fixes |

---

## `.env.example`

For Docker Compose or container workflows, copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

The relevant variables are pre-documented in that file. Docker Compose reads `.env` automatically.
