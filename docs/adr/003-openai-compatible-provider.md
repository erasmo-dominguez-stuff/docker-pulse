# ADR-003 — OpenAI-Compatible Provider Abstraction

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2025-02 |
| **Deciders** | @erasmo-dominguez |

---

## Context

DockerPulse initially shipped with only `OllamaProvider`. Ollama exposes a `/v1/chat/completions` endpoint that mirrors OpenAI's API, so the existing client was already OpenAI-compatible.

Users without a local GPU (or without the RAM for a 7B model) asked for a way to use a cloud LLM. Several cloud services have adopted the OpenAI request/response schema as a de-facto standard: Groq, Cerebras, OpenRouter, Together AI, Mistral, and self-hosted vLLM all accept the same payload.

The options were:

1. Native SDK per provider (e.g. `anthropic`, `groq`, `mistral` Python packages).
2. A single OpenAI-compatible adapter that accepts any `base_url` and `api_key`.
3. LiteLLM as a universal proxy.

## Decision

Implement a single **`OpenAICompatibleProvider`** (`src/adapters/openai_compatible.py`) that uses the `openai` Python client with a custom `base_url`.

```python
client = OpenAI(base_url=base_url, api_key=api_key)
```

Provider routing is a single condition in `factory.py`:

```python
if api_key:
    return OpenAICompatibleProvider(model, base_url, api_key)
else:
    return OllamaProvider(model, ollama_base_url)
```

`_PROVIDER_HINTS` in `openai_compatible.py` maps URL fragments to display names (`groq.com` → `"Groq"`, `cerebras.ai` → `"Cerebras"`, etc.) so `doctor` can show a friendly name.

## Consequences

**Good:**
- Zero new dependencies — the `openai` package was already a dependency of `OllamaProvider`.
- Any future service that speaks `/v1/chat/completions` works without a code change — just update `base_url` in config.
- The `AIProvider` port (`complete()` + `stream_complete()`) means the orchestrator is completely unaware of the underlying service.
- Error handling is unified: `APIConnectionError`, `AuthenticationError`, `RateLimitError`, `NotFoundError` are caught and re-raised as `RuntimeError` with human-readable messages, regardless of the target service.

**Bad / trade-offs:**
- Services that do not implement the OpenAI schema (e.g. native Anthropic API, Google Gemini via native SDK) require their own adapter. The port interface is still satisfied; only the `_wrap()` call differs.
- Streaming via `stream=True` assumes the service implements SSE the same way as OpenAI. Minor variants (e.g. chunk `.delta.content` being `None` vs missing) must be handled per-provider. Current implementation guards against `None` chunks.
- `base_url` defaulting to `None` when `api_key` is absent (local Ollama path) is a subtle invariant — if both are absent and the user passes a `base_url` without an `api_key`, the factory still routes to `OllamaProvider`. This is intentional: Ollama does not require authentication.

## Alternatives considered

**LiteLLM** — a library that normalises 100+ LLM APIs. Rejected: adds a heavy dependency for a problem that is solved adequately by the OpenAI-compatible de-facto standard across the services DockerPulse targets.

**Native SDKs per provider** — `groq`, `anthropic`, etc. Rejected: a new SDK per provider adds maintenance burden and import overhead. The OpenAI-compatible route already covers 95% of the target services.

**Provider enum + switch statement** — explicit cases for Groq, Cerebras, etc. Rejected: equivalent to native SDKs without the benefit, and would break for self-hosted vLLM.
