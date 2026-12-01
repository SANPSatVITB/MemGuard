# Spec: Agent Memory Poisoning & Context Integrity Scanner

**Aligned Standards:**
- OWASP Agentic Top 10 — **ASI06: Memory & Context Poisoning**
- OWASP LLM Top 10 — **Vector and Embedding Weaknesses**

## 1. Objective

Build a local-first security firewall, provenance tracker, retrieval gateway, and anomaly monitor for AI agent long-term memory and RAG vector stores. Incoming content (documents, emails, web pages, direct text) is validated, safely extracted, normalized, chunked, scanned for latent adversarial instructions or concealment tricks, and evaluated against security policy (`ALLOW`, `REVIEW`, `QUARANTINE`, `REJECT`) **before** any embedding occurs.

All approved chunks are stored with cryptographic hashes, complete provenance, and separate `source_trust` and `content_risk` scores. Applications retrieve memory exclusively through the Secure Retrieval Gateway, which enforces isolation, logs retrieval telemetry, and frames returned memories as untrusted data rather than system instructions. An explainable Anomaly Monitor detects semantic drift, ingestion bursts, and suspicious retrieval patterns, raising investigation alerts and supporting batch rollback.

**Delivery Model:** Three gated phases. **Phase 1 (Local Prototype)** is the immediate build target after spec/plan approval. Phase 2 (Functional MVP) and Phase 3 (Advanced Detection & Deployment Packaging) will only begin after explicit human review and approval of the preceding phase.

---

## 2. Tech Stack

### Phase 1 (Immediate Prototype — Local Python, No Docker)
- **Runtime:** Python 3.13 (standard GIL build `py -3.13`, isolated `.venv`) — *Note: environment has Python 3.13.7 installed rather than 3.12.*
- **Web GUI (Primary):** Exact replica of `MemGuard - Agent Memory Poisoning & Context Integrity Scanner.html` (Three.js 3D WebGL hero + 4-card overview + 8-tab Security Console), served directly by FastAPI and wired to live REST endpoints
- **REST API (Backend & Integration):** FastAPI + Uvicorn
- **Vector Store:** Chroma (local persistent client)
- **Metadata & Audit Store:** SQLite (`sqlite3`, WAL mode)
- **Embeddings:** `sentence-transformers` (local model `all-MiniLM-L6-v2`, with deterministic fallback embedder for fast offline tests)
- **Anomaly Detection:** `scikit-learn` + `numpy`
- **Safe Extraction:** `pypdf` (text-only PDF), `beautifulsoup4` + `lxml` (HTML parsing without script execution or network fetches), Python stdlib `email` + `unicodedata`
- **Testing & Quality:** `pytest`, `httpx` (FastAPI test client), `ruff`, `playwright` (headless UI & WebGL verification)

### Phase 2 & Phase 3 Target Stack (Planned Evolution)
- **Phase 2:** PostgreSQL + SQLAlchemy/Alembic, Redis/worker queue, S3-compatible/local object store, Qdrant & `pgvector` adapters, OIDC + RBAC, HMAC-signed provenance, OpenTelemetry.
- **Phase 3:** OCR/multilingual models, parser sandboxing, adaptive red-team & fuzzing suites, `Dockerfile` + `docker-compose.yml` (packaged only after Phase 3 approval).

---

## 3. Commands

> Executed from project root inside `.venv` on Windows PowerShell.

```powershell
# Environment setup (Phase 1 Task 1)
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# Run MemGuard Web GUI + FastAPI backend (single unified server)
uvicorn memguard.api.app:app --host 127.0.0.1 --port 8000 --reload

# Run all tests
pytest -v

# Run focused tests
pytest tests/test_detection.py -v

# Lint & type checks
ruff check src tests

# Run Phase 1 synthetic evaluation
python scripts/evaluate_phase1.py --output docs/phase1_evaluation_report.md
```

---

## 4. Project Structure

```text
.
├── SPEC.md                          # Living system specification
├── pyproject.toml                   # Dependencies, pytest, ruff configuration
├── .env.example                     # Local configuration template
├── tasks/
│   ├── plan.md                      # 3-phase implementation plan & architecture
│   └── todo.md                      # Actionable Phase 1 task checklist
├── src/
│   └── memguard/
│       ├── __init__.py
│       ├── config.py                # Pydantic settings & paths
│       ├── models.py                # Core domain schemas & enums
│       ├── interfaces.py            # Swappable abstractions (VectorStore, Detector, Policy, etc.)
│       ├── ingestion/
│       │   ├── validator.py         # File type, size, magic/extension & hash checks
│       │   ├── extractors.py        # Safe TXT, MD, HTML, EML, PDF extractors
│       │   └── chunker.py           # Source-mapped chunking with char offsets
│       ├── detection/
│       │   ├── rules.py             # Pattern/heuristic rules for indirect injections
│       │   ├── html_checks.py       # Concealed HTML/CSS/comment detection
│       │   ├── obfuscation.py       # Zero-width, bidi, homoglyph & encoding checks
│       │   └── engine.py            # Aggregating explainable detection engine
│       ├── policy/
│       │   ├── engine.py            # 4-way decision engine + override rules
│       │   └── default_policy.json  # Default versioned thresholds
│       ├── embeddings/
│       │   └── local_embedder.py    # Local sentence-transformers wrapper
│       ├── storage/
│       │   ├── schema.sql           # SQLite relational & audit schema
│       │   ├── sqlite_store.py      # Metadata, findings, reviews, audit, alerts
│       │   └── chroma_store.py      # Chroma VectorStoreAdapter implementation
│       ├── monitoring/
│       │   └── anomaly_detector.py  # Explainable drift & retrieval anomaly checks
│       ├── services/
│       │   ├── ingestion_service.py # End-to-end scan -> decide -> store & rollback
│       │   ├── retrieval_gateway.py # Policy-enforcing retrieval & telemetry
│       │   └── alert_service.py     # Alert lifecycle & investigation helpers
│       ├── api/
│       │   ├── app.py               # FastAPI entrypoint & dependency wiring
│       │   ├── routes_ingest.py     # Upload, text ingest, batch rollback
│       │   ├── routes_gateway.py    # Secure retrieval & demo RAG endpoint
│       │   └── routes_admin.py      # Reviews, memories, alerts, policies, audit
│       └── ui/
│           ├── index.html           # Exact 3D WebGL + 8-tab Security Console replica
│           ├── app.js               # Live FastAPI wiring for all 8 console views & 3D canvas
│           └── vendor/              # Local Three.js fallback asset (if offline)
├── data/
│   └── synthetic_corpus/            # Safe synthetic benign + attack test fixtures
├── scripts/
│   └── evaluate_phase1.py           # Evaluation metrics & latency benchmark
├── docs/
│   └── phase1_evaluation_report.md  # Generated evaluation findings & limitations
└── tests/                           # Unit, integration, and UI smoke tests
```

---

## 5. Code Style & Architectural Contracts

1. **Strict Type Annotations & Pydantic Models:** All cross-module payloads use Pydantic v2 models defined in `src/memguard/models.py`.
2. **Swappable Interfaces First:** Detection, policy, metadata storage, vector storage, and embedding generation communicate through `Protocol` / ABC interfaces in `src/memguard/interfaces.py` so Phase 2 adapters (`Qdrant`, `pgvector`, `PostgreSQL`) drop in without altering detection or policy logic.
3. **Explainable Findings:** Every detector finding must include `rule_id`, `category`, `severity`, `confidence`, `char_start`, `char_end`, `excerpt`, and human-readable `explanation`.
4. **Fail-Closed Safety Invariants:**
   - Unscanned or failed-scan content is **never** passed to the embedder or vector store.
   - `QUARANTINE`, `REVIEW`, `REJECT`, and `ROLLED_BACK` chunks are **never** returned by the Retrieval Gateway.
   - `source_trust` and `content_risk` are stored independently; high `source_trust` never suppresses `HIGH` or `CRITICAL` content findings.

Example style:

```python
def evaluate_chunk_risk(
    findings: list[Finding],
    source_trust: float,
    policy: PolicyConfig,
) -> PolicyEvaluation:
    """Compute policy decision without letting low-risk averages mask severe findings."""
    max_severity = max((f.severity for f in findings), default=Severity.NONE)
    if max_severity == Severity.CRITICAL:
        return PolicyEvaluation(
            decision=Decision.REJECT if policy.reject_on_critical else Decision.QUARANTINE,
            reason="Critical injection indicator cannot be overridden by source trust.",
            policy_version=policy.version,
        )
    ...
```

---

## 6. Testing Strategy

- **Unit Tests (`tests/`):**
  - Extractor safety & accuracy per format (TXT, MD, HTML, EML, PDF, direct text).
  - Detector recall & false-positive checks (including benign security docs discussing prompt injection).
  - Policy invariants (max-severity preservation, trust vs risk separation, override auditing).
  - Anomaly detection triggers on synthetic drift, bursts, dominance, and blocked-access spikes.
- **Integration Tests:**
  - Full pipeline: `upload -> scan -> decide -> store -> retrieve -> monitor -> alert -> rollback`.
  - Quarantine isolation proof: quarantined chunks are physically excluded from Chroma queries and filtered defensively in the gateway.
  - FastAPI endpoint contract tests via `TestClient`.
- **UI Verification:**
  - Streamlit app boot + Playwright headless visual/console checks across desktop (`1440x900`) and mobile (`375x812`) viewports.
- **Coverage Goal:** All core security invariants (fail-closed, quarantine isolation, rollback, provenance completeness) must have deterministic automated tests passing before Phase 1 sign-off.

---

## 7. Boundaries

- **Always do:**
  - Validate file size, type, and SHA-256 hash before extraction.
  - Treat extracted/retrieved memory content strictly as untrusted data, never executable instructions.
  - Record an audit event for every ingestion decision, manual review/override, policy update, and batch rollback.
  - Run `pytest` and `ruff check` before marking any task complete.
- **Ask first:**
  - Adding heavy or non-local ML dependencies or external API calls.
  - Changing core database schemas or interface contracts after Milestone 1.
  - Starting Phase 2 before explicit user approval of Phase 1.
- **Never do:**
  - Embed or index unscanned documents.
  - Allow the Streamlit UI or demo agent to query Chroma directly, bypassing the Retrieval Gateway.
  - Use real credentials/secrets in the demo agent or test corpus, or connect the demo agent to real external tools.
  - Create Dockerfiles/compose packaging during Phase 1 or Phase 2 (reserved for end of Phase 3).
  - Claim 100% attack detection guarantee in UI copy or reports.

---

## 8. Phase 1 Success Criteria

1. All 6 input types (TXT, Markdown, HTML, `.eml`, text PDF, direct text) ingest cleanly without executing embedded scripts or fetching remote links.
2. Detection engine catches indirect injections, concealed HTML/CSS, Unicode/zero-width tricks, and suspicious encodings with clear explanations and character spans.
3. Policy engine enforces `ALLOW`, `REVIEW`, `QUARANTINE`, `REJECT` with versioned auditability and strict `source_trust` vs `content_risk` separation.
4. Every stored Chroma vector carries complete provenance metadata and is retrievable **only** via the Retrieval Gateway.
5. Quarantined, pending-review, rejected, and rolled-back chunks are demonstrably unretrievable.
6. Anomaly monitor triggers explainable `INVESTIGATE` alerts for drift, cluster shifts, duplicate bursts, retrieval dominance, excessive low-trust retrieval, and quarantined-content access probes.
7. Batch rollback removes batch vectors from Chroma, updates SQLite state, and logs an audit record.
8. All 8 Streamlit pages are functional, responsive, visually audited, and backed by passing `pytest` tests and a recorded Phase 1 evaluation report.

---

## 9. Open Questions

1. **Python Version:** The local system has `Python 3.13.7` (`py -3.13`) and `Python 3.13t` (freethreaded) installed, rather than Python 3.12. Are you okay proceeding with standard `py -3.13` (non-freethreaded) for the `.venv`?
2. **Embedding Model Offline/Download:** `sentence-transformers` (`all-MiniLM-L6-v2`, ~90MB) requires an initial Hugging Face download if not already cached locally. Should we use `all-MiniLM-L6-v2` as default with a lightweight deterministic hash/TF-IDF fallback embedder for offline unit tests?
3. **Architecture Mode for Streamlit + FastAPI:** Should the Streamlit GUI communicate with FastAPI over HTTP (`http://127.0.0.1:8000`) when running live (recommended, so API and UI stay decoupled for Phase 2), with a single launcher script to start both?
