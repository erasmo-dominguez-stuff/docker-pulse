# CLI Reference

```
dockerpulse [--verbose] COMMAND [OPTIONS]
```

Global option: `-v / --verbose` enables debug tracing (timestamps, module names, full HTTP request details).

---

## `dockerpulse scan`

Scan a Docker image with Trivy and display a severity-coloured CVE table.

```bash
dockerpulse scan <image> [OPTIONS]
```

| Option | Short | Description |
|---|---|---|
| `--severity LIST` | `-s` | Comma-separated filter: `critical`, `high`, `medium`, `low` |
| `--trivy-json FILE` | | Use a pre-generated Trivy JSON instead of running Trivy live |

### Examples

```bash
# Scan all severities
dockerpulse scan python:3.8-slim

# Focus on critical and high
dockerpulse scan python:3.8-slim --severity critical,high

# Use a cached Trivy report (skips the Trivy binary check)
dockerpulse scan myimage --trivy-json /tmp/report.json
```

### Output

```
 Image: python:3.8-slim   Vulnerabilities: 233
──────────────────────────────────────────────────────────────────────
 CVE               Severity   Package        Installed   Fixed
 CVE-2023-45853    CRITICAL   zlib1g         1:1.2.13    1:1.2.13-1+b1
 CVE-2024-0727     HIGH       libssl3        3.0.11      3.0.13-1
 …
──────────────────────────────────────────────────────────────────────
 CRITICAL: 3   HIGH: 36   MEDIUM: 98   LOW: 96
```

---

## `dockerpulse heal`

Scan an image and stream an AI-powered remediation plan.

```bash
dockerpulse heal <image> [OPTIONS]
```

| Option | Short | Description |
|---|---|---|
| `--severity LIST` | `-s` | Severity filter (same as `scan`) |
| `--fix-only` | | Only include CVEs that have a known fix available |
| `--output FORMAT` | `-o` | `plan` (default), `dockerfile`, or `commands` |
| `--model MODEL` | `-m` | Override the LLM model (any Ollama or remote model) |
| `--trivy-json FILE` | | Use a pre-generated Trivy JSON |
| `--save FILE` | | Write the generated output to a file |
| `--verify` | | Build the generated Dockerfile, re-scan it and report which CVEs it removed. Needs `--output dockerfile` and Docker |

### Examples

```bash
# Stream a plain remediation plan
dockerpulse heal python:3.8-slim

# Generate a hardened Dockerfile and save it
dockerpulse heal python:3.8-slim \
  --severity critical,high \
  --fix-only \
  --output dockerfile \
  --save Dockerfile.hardened

# Prove the Dockerfile works: build it, re-scan, report fixed / remaining / new CVEs
dockerpulse heal python:3.8-slim --output dockerfile --fix-only --verify

# Shell commands for automation
dockerpulse heal python:3.8-slim --output commands --fix-only

# Override the model on the fly
dockerpulse heal nginx:latest --model llama3:8b
```

### Output formats

| `--output` | Generated content |
|---|---|
| `plan` (default) | Remediation plan. Sections 1–2 (risk summary and CVE table with package manager and action) are computed from the scan; the model writes sections 3–6 (base image, Dockerfile changes, hardening, residual risk) |
| `dockerfile` | Hardened Dockerfile: digest-pinned `FROM`, version-pinned packages, `USER nobody` |
| `commands` | Shell `apt-get install` / `apk add` commands ready to copy-paste |

### Verifying the Dockerfile (`--verify`)

`--verify` closes the loop in a single pass: it builds the generated Dockerfile from an empty context, re-scans the resulting image with the same `--severity` / `--fix-only` filters, deletes the temporary image, and prints:

- **Fixed** — CVEs present before and gone after.
- **Remaining** — CVEs still present. The report says how many of them were never sent to the LLM because of `vuln_cap`.
- **New** — CVEs that appear only in the patched image.

The build executes the `RUN` steps the model wrote, so only use it on images and models you trust. If the Dockerfile does not build, the build error is shown and the command exits with code 1. There are no retries: the model is not asked to fix its own Dockerfile.

---

## `dockerpulse doctor`

Verify that all runtime dependencies are present and show the active configuration.

```bash
dockerpulse doctor
```

No options. Checks:
- **Trivy**: binary version or Docker fallback availability
- **Provider**: Ollama connectivity + model status, or cloud provider key validity
- **Config files**: which TOML files were loaded
- **Active defaults**: model, severity filter, vuln_cap

### Example output (cloud provider)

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

### Example output (local Ollama)

```
Active defaults:
  model    = deepseek-coder:6.7b

✅ trivy    Trivy (version 0.64.1)
✅ ollama   model deepseek-coder:6.7b — ready
```

---

## `dockerpulse serve`

Start the MCP server.

```bash
dockerpulse serve [OPTIONS]
```

| Option | Short | Description |
|---|---|---|
| `--transport MODE` | `-t` | `stdio` (default — Claude Desktop) or `sse` (HTTP endpoint) |
| `--port PORT` | `-p` | Port for SSE transport (default from config, `8000`) |

```bash
dockerpulse serve                      # stdio transport for Claude Desktop
dockerpulse serve --transport sse      # HTTP SSE at http://localhost:8000/sse
dockerpulse serve --transport sse --port 9000
```

See [mcp.md](mcp.md) for Claude Desktop config and Docker Compose usage.

---

## Debug tracing

Any command accepts `-v / --verbose` before the subcommand:

```bash
dockerpulse -v heal python:3.8-slim
```

This enables `DEBUG` logging across all modules using the Rich handler. Output includes timestamps, module names, full HTTP request/response details from the provider client.

---

## Trivy JSON workflow

Pre-generate a Trivy report and pipe it into DockerPulse. Useful in CI where Trivy runs separately, or to cache results and run `heal` multiple times without re-scanning.

```bash
# Generate the report
trivy image --format json --output /tmp/report.json python:3.8-slim

# Use it
dockerpulse scan myimage --trivy-json /tmp/report.json
dockerpulse heal myimage --trivy-json /tmp/report.json --output dockerfile
```

The `--trivy-json` flag also skips the Trivy/Docker binary check in `doctor`.

---

## Shell completions

Shell completions are not built into the binary to keep the help output clean. If you want them, use Typer's standalone completion script generator:

```bash
# Bash
_DOCKERPULSE_COMPLETE=bash_source dockerpulse > ~/.dockerpulse-complete.bash
echo "source ~/.dockerpulse-complete.bash" >> ~/.bashrc

# Zsh
_DOCKERPULSE_COMPLETE=zsh_source dockerpulse > ~/.dockerpulse-complete.zsh
echo "source ~/.dockerpulse-complete.zsh" >> ~/.zshrc
```
