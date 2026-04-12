# ADR-002 — Trivy as Primary Scanner

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2025-01 |
| **Deciders** | @erasmo-dominguez |

---

## Context

DockerPulse needs a CVE scanner to feed data to the LLM. Several open-source options exist:

- **Trivy** (Aqua Security) — scans OS packages, language dependencies, IaC, secrets. Outputs structured JSON. Widely adopted in CI.
- **Grype** (Anchore) — similar scope to Trivy, strong SBOM integration.
- **Syft** (Anchore) — primarily an SBOM generator; can feed Grype.
- **Clair** (Quay) — server model; requires a running instance.
- **Snyk** — commercial; CLI available but platform-dependent.

The AI remediation use case has specific requirements:

1. **Structured JSON output** — the scanner must return machine-readable data the LLM can reason over.
2. **Image digest** — the hardened Dockerfile needs a `FROM image@sha256:…` pin.
3. **Fix version info** — the LLM prompt needs both the vulnerable version and the fixed version.
4. **No registration / no API key** — must work offline.
5. **Docker fallback** — must work in environments without a local binary.

## Decision

Use **Trivy** as the primary scanner, wrapped by `TrivyScanner` (`src/adapters/trivy_scanner.py`).

Key implementation decisions:

- **JSON output**: `trivy image --format json` — includes `RepoDigests`, installed version, fixed version, and severity for every CVE.
- **Docker fallback**: if `trivy` is not in PATH, `TrivyScanner` re-runs using `docker run aquasec/trivy`. This makes DockerPulse usable with only Docker installed.
- **Digest extraction**: `RepoDigests[0]` from Trivy JSON. Falls back to `docker inspect --format '{{index .RepoDigests 0}}'` for locally-built images with no push history.
- **Pre-generated JSON**: `JsonFileScanner` adapter accepts a `--trivy-json` path, bypassing the binary entirely. Useful in CI that has its own Trivy step.

## Consequences

**Good:**
- Trivy is the most widely adopted open-source container scanner; most CI pipelines already have it.
- `RepoDigests` in Trivy JSON gives us image pinning without a separate `docker inspect` call in the common case.
- The `Scanner` port is minimal (`scan(image) → ScanResult`), so adding Grype later is straightforward.
- The Docker fallback means zero prerequisites beyond Docker for the `make stack-up` workflow.

**Bad / trade-offs:**
- Trivy's JSON schema is not guaranteed stable across major versions. `trivy_parser.py` decodes it defensively, but a Trivy major version bump could require a parser update.
- Locally built images (never pushed) have no `RepoDigests`. The `docker inspect` fallback handles this, but returns `<no value>` on some Docker versions — handled as `None` in the schema.
- Grype may catch CVEs Trivy misses (different vulnerability databases). Offering both scanners simultaneously is deferred to a future Grype adapter.

## Alternatives considered

**Grype** — as capable as Trivy. Rejected as the _primary_ scanner only because Trivy was already the standard in the target CI workflows where DockerPulse was first used. Grype is the intended second scanner (see [proposals/001-rag-cve-enrichment.md](../proposals/001-rag-cve-enrichment.md) roadmap and comparison.md).

**Docker Scout** — requires Docker login and sends data to Docker's platform. Rejected: violates the local-first principle.
