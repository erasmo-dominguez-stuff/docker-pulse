# RAG Architecture Proposal — Real-Time CVE Enrichment

> Status: **proposal** · Priority: 🔴 High · Estimated effort: M (1-2 weeks)

---

## Problem

Today DockerPulse sends raw CVE IDs to the LLM with minimal context:

```
- CVE-2024-1234 | openssl 1.1.1 → 1.1.2 | HIGH
- CVE-2023-5678 | libexpat 2.4.0 | CRITICAL
```

The model has to rely on its training data to fill in descriptions, CVSS scores,
exploit availability, and patch details. This creates three real problems:

1. **Outdated data** — CVEs published after the model's training cutoff are unknown.
2. **Hallucination** — the model may invent CVSS scores, affected versions, or fix commits.
3. **Shallow prioritisation** — without knowing that CVE-X has a public PoC and CVE-Y is
   theoretical, the LLM can't tell you which one to fix tonight vs next sprint.

---

## Proposed solution: RAG pipeline

Retrieve authoritative CVE records from a local vector database *before* calling the LLM.
Inject the retrieved context into the user prompt. The model reasons over facts, not memory.

```
Scan result (N CVEs)
       │
       ▼
┌─────────────────────┐
│  CVE Enricher        │  ← new: src/core/enricher.py
│  for each CVE-ID:   │
│    query vector DB  │
└─────────────────────┘
       │  enriched context
       ▼
┌─────────────────────┐
│  _build_heal_prompt  │  ← updated: injects NVD/GHSA details
└─────────────────────┘
       │
       ▼
┌─────────────────────┐
│  LLM (Ollama)        │  → richer, more accurate remediation plan
└─────────────────────┘
```

Enriched prompt entry (vs today):

```
# Today
- CVE-2024-1234 | openssl 1.1.1 → 1.1.2 | HIGH

# With RAG
- CVE-2024-1234 | openssl 1.1.1 → 1.1.2 | HIGH
  NVD: Heap buffer overflow in OpenSSL's DTLS implementation (CWE-122).
  CVSS 3.1: 9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).
  PoC: public (Exploit-DB #51234). Patch: commit a4f8c3d, upstream 1.1.2.
  GHSA: GHSA-xxxx-yyyy-zzzz. Published 2024-03-15.
```

---

## Data sources

| Source | What it provides | Update frequency | API |
|---|---|---|---|
| **NVD** (NIST) | CVSS, CWE, references, descriptions | Daily | REST API 2.0 (free, rate-limited) |
| **OSV.dev** | Fix commits, affected versions, aliases | Near-real-time | REST + bulk export |
| **GHSA** | GitHub advisories, patch PRs | Near-real-time | GraphQL |
| **VulnCheck** | PoC / exploit availability | Hourly | API key required |

Start with NVD + OSV (both free, no keys needed). Add GHSA and VulnCheck as optional enhancements.

---

## New components

### 1. Port: `VulnerabilityDB`

```python
# src/ports/vulnerability_db.py
from abc import ABC, abstractmethod
from src.schema.cve_context import CVEContext

class VulnerabilityDB(ABC):
    @abstractmethod
    def query(self, cve_id: str) -> CVEContext | None:
        """Return enrichment context for a single CVE ID, or None if not indexed."""
        ...

    @abstractmethod
    def upsert(self, context: CVEContext) -> None:
        """Add or update a CVE record in the database."""
        ...
```

Follows the same hexagonal pattern as `Scanner` and `AIProvider` — the orchestrator
only talks to the port, not to the concrete implementation.

---

### 2. Schema: `CVEContext`

```python
# src/schema/cve_context.py
from pydantic import BaseModel

class CVEContext(BaseModel):
    cve_id: str
    description: str
    cvss_score: float | None
    cvss_vector: str | None
    cwe: str | None
    exploit_available: bool
    published: str          # ISO 8601 date
    references: list[str]
    source: str             # "nvd" | "osv" | "ghsa"
```

---

### 3. Adapter: `ChromaDBAdapter`

```python
# src/adapters/chroma_db.py
import chromadb
from src.ports.vulnerability_db import VulnerabilityDB
from src.schema.cve_context import CVEContext

class ChromaDBAdapter(VulnerabilityDB):
    def __init__(self, persist_path: str = ".dockerpulse/cve_db"):
        self._client = chromadb.PersistentClient(path=persist_path)
        self._col = self._client.get_or_create_collection("cve_contexts")

    def query(self, cve_id: str) -> CVEContext | None:
        results = self._col.query(
            query_texts=[cve_id],
            n_results=1,
            where={"cve_id": cve_id},   # exact match first
        )
        if not results["documents"][0]:
            return None
        return CVEContext.model_validate_json(results["metadatas"][0][0]["json"])

    def upsert(self, context: CVEContext) -> None:
        text = f"{context.cve_id} {context.description}"
        self._col.upsert(
            ids=[context.cve_id],
            documents=[text],
            metadatas=[{"cve_id": context.cve_id, "json": context.model_dump_json()}],
        )
```

ChromaDB was chosen because:
- Runs fully in-process (no extra service)
- Persists to disk (a single folder)
- Zero additional infrastructure for users who only have Docker + Ollama

Alternative: **Qdrant** (better for large datasets, requires a sidecar container).

---

### 4. Ingestion script: `sync_cve_db`

```python
# src/core/ingestion.py
import httpx
from src.ports.vulnerability_db import VulnerabilityDB
from src.schema.cve_context import CVEContext

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

def sync_nvd(db: VulnerabilityDB, days_back: int = 30) -> int:
    """Download recent NVD CVEs and upsert into the vector DB. Returns count."""
    params = {"pubStartDate": _iso_days_ago(days_back), "resultsPerPage": 2000}
    count = 0

    with httpx.Client() as client:
        resp = client.get(NVD_API, params=params, timeout=60)
        resp.raise_for_status()
        for item in resp.json().get("vulnerabilities", []):
            ctx = _parse_nvd_item(item)
            db.upsert(ctx)
            count += 1
    return count

def _parse_nvd_item(item: dict) -> CVEContext:
    cve = item["cve"]
    metrics = cve.get("metrics", {})
    cvss = metrics.get("cvssMetricV31", [{}])[0].get("cvssData", {})
    return CVEContext(
        cve_id=cve["id"],
        description=cve["descriptions"][0]["value"],
        cvss_score=cvss.get("baseScore"),
        cvss_vector=cvss.get("vectorString"),
        cwe=_first_cwe(cve),
        exploit_available=False,   # NVD doesn't track this — add VulnCheck later
        published=cve["published"],
        references=[r["url"] for r in cve.get("references", [])[:5]],
        source="nvd",
    )
```

Called by the new CLI command `dockerpulse sync-db`.

---

### 5. Enricher: `enrich_vulnerabilities`

```python
# src/core/enricher.py
from src.ports.vulnerability_db import VulnerabilityDB
from src.schema.vulnerability import Vulnerability
from src.schema.cve_context import CVEContext

def enrich_vulnerabilities(
    vulns: list[Vulnerability],
    db: VulnerabilityDB,
) -> dict[str, CVEContext]:
    """Return a mapping cve_id → CVEContext for all vulns found in the DB."""
    result = {}
    for v in vulns:
        ctx = db.query(v.id)
        if ctx:
            result[v.id] = ctx
    return result
```

---

### 6. Orchestrator change (backward-compatible)

```python
# src/core/orchestrator.py  (change signature)
def run_heal(
    scan_result: ScanResult,
    provider: AIProvider,
    severities: list[str] | None = None,
    fix_only: bool = False,
    output_format: str = "plan",
    db: VulnerabilityDB | None = None,   # ← new, optional
) -> str:
    filtered = filter_vulnerabilities(scan_result.vulnerabilities, severities, fix_only)
    if not filtered:
        return "No vulnerabilities match the current filters."

    enrichment = enrich_vulnerabilities(filtered, db) if db else {}
    user_prompt = _build_heal_prompt(scan_result.target, filtered[:20], enrichment)
    ...
```

The `db=None` default means existing callers (CLI, MCP server, tests) are unaffected.

---

### 7. CLI additions

```
dockerpulse sync-db               # download last 30 days of NVD CVEs
dockerpulse sync-db --days 365    # initial full load
dockerpulse heal nginx:latest --use-rag   # enable enrichment at heal time
```

New environment variables:

| Variable | Default | Description |
|---|---|---|
| `DOCKERPULSE_VECTOR_DB_PATH` | `.dockerpulse/cve_db` | Local ChromaDB storage path |
| `DOCKERPULSE_EMBED_MODEL` | `nomic-embed-text` | Ollama embedding model for indexing |
| `NVD_API_KEY` | _(none)_ | Optional — removes NVD rate limit (10 req/s vs 50) |

---

### 8. Docker Compose additions

```yaml
# docker-compose.yml additions
services:
  sync-db:
    build: .
    command: dockerpulse sync-db
    volumes:
      - cve_db:/app/.dockerpulse/cve_db
    depends_on:
      - ollama

volumes:
  cve_db:         # persists across restarts
```

Run once after `make stack-up`:
```bash
docker compose run --rm sync-db
```

---

## Files to create / modify

| File | Action | Notes |
|---|---|---|
| `src/ports/vulnerability_db.py` | **Create** | `VulnerabilityDB(ABC)` with `query()` + `upsert()` |
| `src/schema/cve_context.py` | **Create** | Pydantic model for enriched CVE data |
| `src/adapters/chroma_db.py` | **Create** | ChromaDB implementation of `VulnerabilityDB` |
| `src/adapters/nvd_client.py` | **Create** | NVD API 2.0 fetcher + parser |
| `src/adapters/osv_client.py` | **Create** | OSV.dev fetcher (second source) |
| `src/core/ingestion.py` | **Create** | Orchestrates NVD + OSV sync |
| `src/core/enricher.py` | **Create** | `enrich_vulnerabilities()` |
| `src/core/orchestrator.py` | **Modify** | Add optional `db` param to `run_heal` / `run_heal_stream` |
| `src/core/factory.py` | **Modify** | Add `create_db()` — returns `ChromaDBAdapter` or `None` |
| `src/cli/main.py` | **Modify** | Add `sync-db` command + `--use-rag` flag to `heal` |
| `src/mcp/server.py` | **Modify** | Pass `db` to `run_heal` when `--use-rag` env var is set |
| `tests/unit/test_adapters.py` | **Modify** | Add `ChromaDBAdapter` tests (in-memory client) |
| `tests/unit/test_core.py` | **Modify** | Add `enrich_vulnerabilities` tests + `run_heal(db=...)` tests |
| `docker-compose.yml` | **Modify** | Add `sync-db` service + `cve_db` volume |

---

## New dependencies

```toml
# pyproject.toml
[project.optional-dependencies]
rag = [
    "chromadb>=0.5",
    "httpx>=0.27",          # already present
]
```

Install with: `pip install -e '.[rag]'`

ChromaDB pulls in `sentence-transformers` by default but we bypass that by using
Ollama's embedding endpoint directly — keeping the stack fully local.

---

## Expected improvement

| Scenario | Today | With RAG |
|---|---|---|
| CVE published 2 months ago | Model may not know it | Full NVD record available |
| CVSS score accuracy | Estimated from description | Exact score from NVD |
| Exploit availability | Unknown | Flagged if PoC exists |
| Fix commit reference | Generic advice | Exact commit hash + upstream PR |
| Prioritisation quality | Based on severity label only | Based on CVSS + exploit + patch status |

---

## Phased implementation

| Phase | Scope | Deliverable |
|---|---|---|
| **1** | Ports + schema + ChromaDB adapter + NVD ingestion | `dockerpulse sync-db` works, indexes NVD |
| **2** | Enricher + orchestrator integration + `--use-rag` flag | `heal --use-rag` produces richer plans |
| **3** | OSV.dev second source + `sync-db --source osv` | Better coverage for Python/npm packages |
| **4** | Docker Compose `sync-db` service + volume | Zero-setup for Docker users |
| **5** | VulnCheck adapter (exploit status) | Actionable exploit triage |

Each phase is independently deployable. Phase 1 alone has value (indexed CVE search).
