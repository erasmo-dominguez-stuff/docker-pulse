# ADR-001 — Hexagonal Architecture (Ports & Adapters)

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2025-01 |
| **Deciders** | @erasmo-dominguez |

---

## Context

DockerPulse needs to support multiple backends at two key integration points:

1. **Scanners** — today Trivy, tomorrow Grype, Syft, or a remote scanning API.
2. **AI providers** — today Ollama, tomorrow Groq, Cerebras, Anthropic, or a self-hosted vLLM.

A naive implementation would wire the CLI directly to Trivy and Ollama, making it impossible to swap either without touching business logic.

Additionally, both the CLI and an MCP server must expose the same functionality. Without a clear boundary, logic would duplicate across entry points.

## Decision

Adopt **hexagonal architecture** (ports & adapters / clean architecture):

- **Ports** (`src/ports/`) — abstract interfaces (Python ABCs). Define what a scanner and an AI provider must do, not how.
- **Adapters** (`src/adapters/`) — concrete implementations. Each adapter implements exactly one port.
- **Core** (`src/core/`) — business logic. Depends only on ports and schema. Never imports from `cli/`, `mcp/`, or concrete adapters.
- **Entry points** (`src/cli/`, `src/mcp/`) — thin wrappers. Parse input, call core, format output. Zero business logic.
- **Schema** (`src/schema/`) — Pydantic v2 models shared across all layers. The only shared data contract.

```
Entry points  →  Core (via ports)  →  Adapters  →  External systems
```

A `factory.py` in `core/` reads config and wires the correct adapters at startup. Entry points call `factory.create_scanner()` and `factory.create_provider()`; they never import concrete adapters.

## Consequences

**Good:**
- Adding Grype as a scanner requires one new file (`src/adapters/grype_scanner.py`) and one branch in `factory.py`. Zero changes to CLI, MCP, or orchestrator.
- Unit tests can inject mock adapters without touching I/O. 160 tests pass with zero network calls.
- CLI and MCP share 100% of the business logic in orchestrator.py with no duplication.
- The `--verbose` flag and Rich logging can be added to utils without touching any adapter.

**Bad / trade-offs:**
- More files for simple features. Adding a one-time config option still requires updating `DockerPulseConfig`, `_DEFAULTS`, an env var mapping, `sample_config()`, and tests.
- The factory layer is an extra indirection that newcomers must understand before following a call chain.

## Alternatives considered

**Flat, direct imports** — CLI calls Trivy and Ollama directly. Rejected: untestable, rigid, would require duplication in an MCP server.

**Plugin system with entry-point discovery** — pip-installable scanner/provider packages. Rejected: over-engineered for the current scale; can be added later if the plugin ecosystem warrants it.
