# Tool Comparison

DockerPulse is a local-first, open-source **AI remediation layer** on top of Trivy. It is not a full security platform — there is no dashboard, no policy engine, and no registry integration.

---

## Feature matrix

| Feature | DockerPulse | Docker Scout | Snyk Container | Grype | Trivy alone |
|---|:---:|:---:|:---:|:---:|:---:|
| **CVE scanning** | ✅ via Trivy | ✅ | ✅ | ✅ | ✅ |
| **AI remediation (streaming)** | ✅ | ⚠️ static tips | ✅ DeepCode AI | ❌ | ❌ |
| **Runs fully local** | ✅ | ❌ | ❌ | ✅ | ✅ |
| **Local LLM (Ollama)** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **Cloud LLM (Groq / Cerebras)** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **Multiple output formats** | ✅ plan / Dockerfile / commands | ❌ | ❌ | ❌ | ❌ |
| **Custom prompts** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **MCP server** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **GitHub Action** | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Pluggable scanner/provider** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **SBOM generation** | ❌ | ✅ | ✅ | ✅ | ✅ |
| **IaC / Dockerfile linting** | ❌ | ❌ | ✅ | ❌ | ✅ |
| **Secret scanning** | ❌ | ❌ | ✅ | ❌ | ✅ |
| **Dashboard / GUI** | ❌ | ✅ | ✅ | ❌ | ❌ |
| **Auto PR with fix** | ❌ | ❌ | ✅ | ❌ | ❌ |
| **Open source** | ✅ MIT | ⚠️ CLI only | ❌ | ✅ | ✅ Apache-2 |
| **Price** | Free | Freemium | Freemium | Free | Free |

---

## Where DockerPulse wins

- **Local-first privacy**: scan and remediate without sending your image data or CVE list to any third-party service.
- **Streaming AI output**: tokens arrive as the LLM reasons, so you see the plan build in real time.
- **Any LLM**: swap between local Ollama and 200+ cloud models by changing one config line — no code changes.
- **Multiple output formats**: get a prose plan, a drop-in `Dockerfile`, or shell commands from the same scan.
- **MCP agent integration**: Claude, Cursor, or any MCP-capable client can call `heal_image` and `scan_image` as native tools without a terminal.
- **Pluggable architecture**: add Grype, Anthropic, or a custom scanner in one file — no rewiring.
- **Custom prompts**: replace any system prompt with your own Markdown file via env var.

## Where DockerPulse loses

- **No SBOM**: for CycloneDX / SPDX outputs, use `trivy sbom` or Syft alongside DockerPulse.
- **No IaC scanning**: Trivy's `--scanners config` or Snyk handles Terraform/Kubernetes misconfigs.
- **No dashboard**: for a web UI over scan results, Docker Scout or Anchore Enterprise fills the gap.
- **No PR automation**: Snyk's auto-fix PRs require their platform. DockerPulse generates the content; wiring it to GitHub is left to your CI scripts.
- **No registry webhooks**: DockerPulse is triggered manually or via CI job, not on image push.

---

## Pairing DockerPulse with other tools

DockerPulse is designed to complement rather than replace:

- **Trivy + DockerPulse**: Trivy scans; DockerPulse feeds the JSON to an LLM for remediation. Use Trivy directly for SBOM, secret scanning, or IaC checks.
- **Snyk + DockerPulse**: Snyk for PR-level blocking and secret detection; DockerPulse for interactive remediation planning in the terminal or via MCP.
- **Grype + DockerPulse** _(planned)_: Grype as an alternative scanner source via the `Scanner` adapter interface.

---

## Scanner architecture note

DockerPulse wraps Trivy today but is not coupled to it. The `Scanner` port (`src/ports/scanner.py`) is a one-method ABC:

```python
class Scanner(ABC):
    @abstractmethod
    def scan(self, image: str) -> ScanResult: ...
```

A Grype adapter would be `src/adapters/grype_scanner.py` + one branch in `factory.py`. The orchestrator, CLI, and MCP tools require zero changes. See [ADR-002](adr/002-scanner-abstraction.md) for the design rationale.
