# Architecture

DockerPulse is built around a **hexagonal architecture** (ports & adapters). Business logic lives exclusively in `src/core/`; all I/O — scanners, AI providers, CLI, MCP — is mediated by abstract interfaces (ports) and swappable concrete implementations (adapters).

---

## Component overview

```mermaid
graph TB
    subgraph entry["Entry Points (Driving Adapters)"]
        CLI["CLI<br/><code>src/cli/main.py</code>"]
        MCP["MCP Server<br/><code>src/mcp/server.py</code>"]
    end

    subgraph core["Core — Business Logic"]
        FACTORY["factory.py<br/><small>wires adapters from config</small>"]
        ORCH["orchestrator.py<br/><small>scan → filter → prompt → stream</small>"]
        FILTER["filter.py<br/><small>severity + fix_only</small>"]
    end

    subgraph ports["Ports — Interfaces"]
        SP["Scanner ABC<br/><code>src/ports/scanner.py</code>"]
        PP["AIProvider ABC<br/><code>src/ports/ai_provider.py</code>"]
    end

    subgraph adapters["Driven Adapters"]
        TRIVY["TrivyScanner<br/><small>subprocess + Docker fallback</small>"]
        JSON["JsonFileScanner<br/><small>pre-generated Trivy JSON</small>"]
        OLLAMA["OllamaProvider<br/><small>local Ollama</small>"]
        COMPAT["OpenAICompatibleProvider<br/><small>Groq · Cerebras · OpenRouter · vLLM</small>"]
    end

    subgraph external["External Systems"]
        TRIVY_BIN["Trivy binary<br/><small>or aquasec/trivy container</small>"]
        DOCKER["Docker daemon<br/><small>digest + history</small>"]
        LLM_LOCAL["Ollama<br/><small>localhost:11434</small>"]
        LLM_CLOUD["Cloud LLM API<br/><small>/v1/chat/completions</small>"]
    end

    subgraph shared["Shared"]
        SCHEMA["schema/vulnerability.py<br/><small>ScanResult · Vulnerability</small>"]
        CONFIG["utils/config.py<br/><small>layered TOML + env vars</small>"]
        PROMPTS["utils/prompts.py<br/><small>LRU-cached .md loader</small>"]
        TRACE["utils/trace.py<br/><small>Rich logging</small>"]
    end

    CLI --> FACTORY
    MCP --> FACTORY
    FACTORY --> ORCH
    FACTORY --> SP
    FACTORY --> PP
    ORCH --> FILTER
    ORCH --> SP
    ORCH --> PP
    ORCH --> PROMPTS
    SP --> TRIVY
    SP --> JSON
    PP --> OLLAMA
    PP --> COMPAT
    TRIVY --> TRIVY_BIN
    TRIVY --> DOCKER
    OLLAMA --> LLM_LOCAL
    COMPAT --> LLM_CLOUD
    FACTORY --> CONFIG
    ORCH --> SCHEMA

    style entry fill:#4dabf7,color:#fff,stroke:#339af0
    style core fill:#51cf66,color:#fff,stroke:#40c057
    style ports fill:#ffd43b,color:#222,stroke:#fab005
    style adapters fill:#ff922b,color:#fff,stroke:#fd7e14
    style external fill:#868e96,color:#fff,stroke:#495057
    style shared fill:#cc5de8,color:#fff,stroke:#ae3ec9
```

**Layer rule**: no business logic in `src/cli/` or `src/mcp/`. Both call `orchestrator.py` and only format/display the result. Adapters never talk to each other directly.

---

## Request lifecycle (sequence)

```mermaid
sequenceDiagram
    actor U as User / MCP Client
    participant CLI as CLI or MCP
    participant F as factory.py
    participant O as orchestrator.py
    participant S as Scanner (port)
    participant P as AIProvider (port)

    U->>CLI: dockerpulse heal python:3.8-slim
    CLI->>F: create_scanner(config)
    CLI->>F: create_provider(config)
    F-->>CLI: TrivyScanner
    F-->>CLI: OllamaProvider (or OpenAICompatibleProvider)

    CLI->>O: run_scan(scanner, image)
    O->>S: scanner.scan(image)
    S-->>O: ScanResult(vulns=233, digest="sha256:abc…")

    CLI->>O: run_heal_stream(scan_result, provider, …)
    O->>O: filter_vulnerabilities(vulns, severities, fix_only)
    O->>O: vulns[:vuln_cap]  — cap to avoid token overflow
    O->>O: _build_heal_prompt(target, capped_vulns, digest)
    O->>O: load_prompt(output_format)
    O->>P: provider.stream_complete(system, user)
    P-->>CLI: Iterator[str] — tokens streamed as they arrive
    CLI-->>U: streamed output to terminal / MCP response
```

---

## Config layering

Each layer can override any key from the layer below. Only explicitly set keys are replaced — partial files work correctly.

```mermaid
flowchart LR
    A["① CLI flags\n<small>highest priority</small>"]
    B["② Environment vars\n<small>DOCKERPULSE_*</small>"]
    C["③ Project config\n<small>.dockerpulse.toml</small>"]
    D["④ User config\n<small>~/.config/dockerpulse/config.toml</small>"]
    E["⑤ Built-in defaults\n<small>lowest priority</small>"]
    R["Resolved Config"]

    E --> R
    D --> R
    C --> R
    B --> R
    A --> R

    style A fill:#f03e3e,color:#fff,stroke:#c92a2a
    style E fill:#868e96,color:#fff,stroke:#495057
    style R fill:#51cf66,color:#fff,stroke:#40c057
```

---

## Provider routing

```mermaid
flowchart TD
    START["Config loaded"]
    CHECK{"provider.api_key\nset?"}
    OLLAMA["OllamaProvider\n<small>http://localhost:11434/v1</small>"]
    COMPAT["OpenAICompatibleProvider\n<small>Groq · Cerebras · OpenRouter\nTogether AI · Mistral · vLLM</small>"]
    HINT["Provider name detected from URL\n<small>shown in `doctor` output</small>"]

    START --> CHECK
    CHECK -- "No (local mode)" --> OLLAMA
    CHECK -- "Yes (cloud mode)" --> COMPAT
    COMPAT --> HINT

    style OLLAMA fill:#51cf66,color:#fff,stroke:#40c057
    style COMPAT fill:#4dabf7,color:#fff,stroke:#339af0
```

---

## Source tree

```
src/
├── cli/main.py                  # Typer commands — argument parsing + Rich display only
├── mcp/server.py                # FastMCP tools — thin wrappers over core/
├── core/
│   ├── factory.py               # Wires adapters from config (create_scanner, create_provider)
│   ├── filter.py                # Severity + fix_only filtering
│   └── orchestrator.py          # scan → filter → prompt → provider loop
├── ports/
│   ├── scanner.py               # Scanner ABC — scan(image) → ScanResult
│   └── ai_provider.py           # AIProvider ABC — complete() + stream_complete()
├── adapters/
│   ├── trivy_scanner.py         # Trivy binary + Docker fallback + digest extraction
│   ├── json_file_scanner.py     # Reads pre-generated Trivy JSON
│   ├── trivy_parser.py          # Trivy JSON → ScanResult (digest from RepoDigests)
│   ├── docker_history.py        # docker history --no-trunc wrapper
│   ├── ollama.py                # OllamaProvider (local Ollama — OpenAI-compatible HTTP)
│   └── openai_compatible.py     # OpenAICompatibleProvider (Groq, Cerebras, OpenRouter, …)
├── prompts/                     # LLM system prompts (.md, one per output format)
│   ├── heal_system.md           # plan output (default)
│   ├── heal_dockerfile.md       # hardened Dockerfile with digest-pinned FROM + USER nobody
│   └── heal_commands.md         # shell patch commands
├── schema/vulnerability.py      # Pydantic v2: Vulnerability, ScanResult (+ digest)
└── utils/
    ├── config.py                # Layered config loader (TOML files + env vars)
    ├── prompts.py               # load_prompt() — LRU-cached file reader
    └── trace.py                 # get_logger(), setup_logging(verbose) — Rich logging
```

---

## Scan pipeline (detail)

```
run_scan(scanner, image) → ScanResult
  └─▶ scanner.scan(image)
        ├─ TrivyScanner     → subprocess trivy / aquasec/trivy container fallback
        │                   → trivy_parser.parse_trivy_json() → ScanResult
        │                   → TrivyScanner._get_digest() → docker inspect fallback
        └─ JsonFileScanner  → file read → trivy_parser.parse_trivy_json()
  └─▶ ScanResult(target, scanner="trivy", vulnerabilities=[…], digest="sha256:…"|None)
```

## Heal pipeline (detail)

```
run_heal_stream(scan_result, provider, severities, fix_only, output_format, vuln_cap)
  └─▶ filter_vulnerabilities(vulns, severities, fix_only)
  └─▶ vulns[:vuln_cap]            # default 10 — avoids token overflow
  └─▶ _build_heal_prompt(target, capped_vulns, digest)
        └─ "- CVE-xxxx | pkg ver → fix | SEVERITY"
           + "Pinned reference: image@sha256:…" when digest available
  └─▶ load_prompt(output_format)  # LRU-cached from src/prompts/<format>.md
  └─▶ provider.stream_complete(system_prompt, user_prompt)
        ├─ OllamaProvider           → POST /v1/chat/completions (stream=True)
        └─ OpenAICompatibleProvider → POST /v1/chat/completions (stream=True)
           yields tokens → CLI prints / MCP returns complete string
```

---

## Extension points

| What to add | Where to implement | Where to register |
|---|---|---|
| New scanner (e.g. Grype) | `src/adapters/<name>_scanner.py` subclassing `Scanner` | `create_scanner()` in `src/core/factory.py` |
| New AI provider (e.g. Anthropic) | `src/adapters/<name>.py` subclassing `AIProvider` | `create_provider()` in `src/core/factory.py` |
| New output format | `src/prompts/<format>.md` system prompt | `--output` choices in `src/cli/main.py` + `heal_image` in MCP |
| New CLI command | `@app.command()` in `src/cli/main.py` | auto-registered by Typer |
| New MCP tool | `@mcp.tool()` in `src/mcp/server.py` | auto-registered by FastMCP |
| New config option | Field in `DockerPulseConfig` + `_DEFAULTS` + env var mapping | `sample_config()` + README env-vars table |

See [CONTRIBUTING.md](../CONTRIBUTING.md) for step-by-step guides for each extension type.
