# DockerPulse — GitHub Action

> Scan Docker images for CVEs and generate AI-powered remediation plans, directly inside your CI workflow.

[![Action](https://img.shields.io/badge/GitHub%20Action-dockerpulse-blue?logo=github-actions)](https://github.com/erasmo-dominguez-stuff/docker-pulse)

---

## Usage

```yaml
- uses: erasmo-dominguez-stuff/docker-pulse/.github/actions/dockerpulse@main
  with:
    image: python:3.8-slim
```

Results are automatically written to the **job summary** (visible in the Actions UI). The raw Trivy JSON is exposed via the `trivy-json` output for further processing.

---

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `image` | ✅ | — | Docker image to scan (`python:3.8-slim`, `nginx:latest`, etc.) |
| `command` | | `scan` | `scan` or `heal` |
| `severity` | | all | Comma-separated filter: `critical,high,medium,low` |
| `fix-only` | | `false` | Only include CVEs that have a known fix available |
| `fail-on` | | — | Fail the workflow if CVEs of this severity are found (e.g. `CRITICAL`) |
| `output` | | `plan` | Heal output format: `plan` \| `dockerfile` \| `commands` |
| `save` | | — | Write heal output to this file path (e.g. `Dockerfile.hardened`) |
| `model` | | `deepseek-coder:6.7b` | Ollama model to use for `heal` |
| `ollama-url` | | `http://localhost:11434` | Ollama server URL (for `heal` only) |

## Outputs

| Output | Description |
|---|---|
| `trivy-json` | Absolute path to the raw Trivy JSON report |

---

## Examples

### Block PRs on CRITICAL vulnerabilities

```yaml
- uses: erasmo-dominguez-stuff/docker-pulse/.github/actions/dockerpulse@main
  with:
    image: python:3.8-slim
    severity: critical,high
    fail-on: CRITICAL
```

### Scan only — informational, never fails

```yaml
- uses: erasmo-dominguez-stuff/docker-pulse/.github/actions/dockerpulse@main
  with:
    image: nginx:latest
    severity: critical,high
```

### Upload raw Trivy report as artifact

```yaml
- id: dp
  uses: erasmo-dominguez-stuff/docker-pulse/.github/actions/dockerpulse@main
  with:
    image: python:3.8-slim

- uses: actions/upload-artifact@v4
  with:
    name: trivy-report
    path: ${{ steps.dp.outputs.trivy-json }}
```

### Generate a hardened Dockerfile (self-hosted runner with Ollama)

```yaml
- uses: erasmo-dominguez-stuff/docker-pulse/.github/actions/dockerpulse@main
  with:
    image: python:3.8-slim
    command: heal
    severity: critical,high
    fix-only: 'true'
    output: dockerfile
    save: Dockerfile.hardened
    model: deepseek-coder:6.7b
```

### Heal against a remote Ollama endpoint

```yaml
- uses: erasmo-dominguez-stuff/docker-pulse/.github/actions/dockerpulse@main
  with:
    image: nginx:latest
    command: heal
    output: commands
    ollama-url: ${{ secrets.OLLAMA_URL }}
```

---

## Requirements for `heal`

The `heal` command requires a running Ollama instance with the target model already pulled.

**Option A — Self-hosted runner:**
```bash
ollama pull deepseek-coder:6.7b  # once, on the runner machine
ollama serve                       # must be running when the job executes
```

**Option B — External endpoint:**
Store the URL in a repository secret (`OLLAMA_URL`) and pass it via `ollama-url`.

---

## How it works

1. Installs Trivy (Linux via official install script; macOS via Homebrew)
2. Installs DockerPulse from the repo source
3. Runs `dockerpulse scan` or `dockerpulse heal` and writes output to the job summary
4. (Optional) Runs `trivy --exit-code 1` to fail the workflow on the configured severity

See [examples/workflows/ci-scan.yml](../../../examples/workflows/ci-scan.yml) for a complete workflow with all four usage patterns.
