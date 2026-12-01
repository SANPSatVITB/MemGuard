# Task Checklist: Agent Memory Poisoning & Context Integrity Scanner

> **Active Scope:** Phase 1 — Local Working Prototype  
> Phase 2 and Phase 3 tasks will be expanded here only after Phase 1 review and approval.

---

## Milestone 1A: Foundation & Safe Ingestion

### Task 1: Project Scaffolding, Config, Domain Models & Interfaces
**Description:** Initialize the Python 3.13 virtual environment, package configuration (`pyproject.toml`), settings management, core Pydantic domain models (documents, chunks, findings, provenance, policy decisions, retrieval events, alerts, audit events), and abstract interfaces (`Parser`, `Detector`, `PolicyEngine`, `VectorStoreAdapter`, `MetadataStore`, `Embedder`).  
**Acceptance criteria:**
- [ ] Virtual environment created with `py -3.13` and core dependencies (`fastapi`, `uvicorn`, `chromadb`, `sentence-transformers`, `scikit-learn`, `pypdf`, `beautifulsoup4`, `lxml`, `pytest`) install cleanly.
- [ ] All domain schemas enforce separate `source_trust` and `content_risk` fields and full provenance attributes.
- [ ] All subsystem interfaces are defined independently of Chroma/SQLite specifics.
**Verification:**
- [ ] Tests pass: `pytest tests/test_models.py -v`
- [ ] Lint clean: `ruff check src tests`
**Dependencies:** None  
**Files likely touched:**
- `pyproject.toml`
- `.env.example`
- `src/memguard/config.py`
- `src/memguard/models.py`
- `src/memguard/interfaces.py`
- `tests/test_models.py`
**Estimated scope:** Medium (5–6 files)

### Task 2: SQLite Metadata Store & Append-Only Audit Trail
**Description:** Implement the SQLite relational schema and `SQLiteMetadataStore` implementing `MetadataStore` for ingestion batches, documents, chunks, findings, policy decisions, human reviews, retrieval events, alerts, versioned policies, and append-only audit events.  
**Acceptance criteria:**
- [ ] Schema supports batch/document status transitions (`ALLOW`, `REVIEW`, `QUARANTINE`, `REJECT`, `ROLLED_BACK`).
- [ ] Every state change can append an immutable audit event with actor, timestamp, and metadata JSON.
- [ ] Unit tests verify CRUD, batch lookup, and audit log ordering.
**Verification:**
- [ ] Tests pass: `pytest tests/test_sqlite_store.py -v`
- [ ] Manual check: Verify SQLite database initializes cleanly in a temp directory with WAL mode enabled.
**Dependencies:** Task 1  
**Files likely touched:**
- `src/memguard/storage/schema.sql`
- `src/memguard/storage/sqlite_store.py`
- `tests/test_sqlite_store.py`
**Estimated scope:** Medium (3 files)

### Task 3: File Validation, Safe Multi-Format Extractors & Source-Mapped Chunker
**Description:** Build file validation (allowed types, size caps, SHA-256 hashing, raw artifact archival), safe text extractors for TXT, Markdown, HTML (retaining hidden markup cues without executing scripts or fetching external URLs), `.eml` (headers + plain/HTML parts), text-based PDFs (`pypdf`), and direct text input, plus a deterministic chunker preserving exact character offsets.  
**Acceptance criteria:**
- [ ] All 6 input formats extract cleanly and record extraction metadata (parser version, hidden element counts, MIME/header info).
- [ ] Oversized, binary/unsupported, or malformed inputs fail closed with structured validation errors.
- [ ] Chunks retain `chunk_index`, `char_start`, `char_end`, and `chunk_sha256`.
**Verification:**
- [ ] Tests pass: `pytest tests/test_ingestion.py -v`
- [ ] Manual check: Confirm HTML extractor flags `<script>` / external image links without executing or fetching them.
**Dependencies:** Task 1  
**Files likely touched:**
- `src/memguard/ingestion/validator.py`
- `src/memguard/ingestion/extractors.py`
- `src/memguard/ingestion/chunker.py`
- `tests/test_ingestion.py`
**Estimated scope:** Medium (4 files)

### Checkpoint 1: After Tasks 1–3
- [ ] All Milestone 1A tests pass (`pytest -v`)
- [ ] `ruff check src tests` passes with zero errors
- [ ] SQLite metadata store and all 6 safe extractors verified

---

## Milestone 1B: Detection, Policy & Memory Storage

### Task 4: Explainable Detection Engine
**Description:** Implement the multi-layer detection engine covering: (a) rule-based indirect prompt injection detection (instruction overrides, fake system/developer messages, secret requests, unauthorized tool calls, data exfiltration, persistent memory writes, retrieval manipulation, fake admin/safety approvals), (b) concealed HTML/CSS/comment inspection, and (c) Unicode zero-width, bidirectional override, confusable, and suspicious encoding (Base64/hex) indicators.  
**Acceptance criteria:**
- [ ] Every finding reports category, severity (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), confidence (`0–1`), character offsets, evidence excerpt, and human-readable explanation.
- [ ] Benign technical/security prose discussing prompt injection does not trigger critical false positives by default.
- [ ] Document-level aggregation preserves max chunk severity and counts findings by category.
**Verification:**
- [ ] Tests pass: `pytest tests/test_detection.py -v`
- [ ] Manual check: Inspect sample outputs for each attack family to confirm clear "why flagged" explanations.
**Dependencies:** Task 3  
**Files likely touched:**
- `src/memguard/detection/rules.py`
- `src/memguard/detection/html_checks.py`
- `src/memguard/detection/obfuscation.py`
- `src/memguard/detection/engine.py`
- `tests/test_detection.py`
**Estimated scope:** Medium (5 files)

### Task 5: Policy Engine (`ALLOW`, `REVIEW`, `QUARANTINE`, `REJECT`)
**Description:** Implement the versioned policy engine that evaluates chunk and document findings alongside `source_trust` to produce `ALLOW`, `REVIEW`, `QUARANTINE`, or `REJECT`, plus manual review override logic.  
**Acceptance criteria:**
- [ ] High `source_trust` never suppresses `HIGH` or `CRITICAL` content findings.
- [ ] A single high-severity chunk cannot be masked by low-risk average scores across other chunks.
- [ ] Every decision stamps `policy_version`, and manual overrides require actor + reason and generate an audit event.
**Verification:**
- [ ] Tests pass: `pytest tests/test_policy.py -v`
**Dependencies:** Task 1, Task 4  
**Files likely touched:**
- `src/memguard/policy/default_policy.json`
- `src/memguard/policy/engine.py`
- `tests/test_policy.py`
**Estimated scope:** Small (3 files)

### Task 6: Local Embedder, Chroma Vector Adapter & Ingestion/Rollback Service
**Description:** Implement the `sentence-transformers` embedder, `ChromaVectorStore` adapter, and `IngestionService` orchestrating `validate -> extract -> chunk -> scan -> decide -> store` plus batch/document rollback.  
**Acceptance criteria:**
- [ ] Unscanned, `REVIEW`, `QUARANTINE`, and `REJECT` chunks are never embedded or inserted into Chroma.
- [ ] Approved chunks in Chroma carry full provenance metadata (`doc_id`, `batch_id`, `source_trust`, `content_risk`, hashes, versions).
- [ ] Rolling back a batch deletes its vectors from Chroma, marks SQLite records `ROLLED_BACK`, and records an audit event.
**Verification:**
- [ ] Tests pass: `pytest tests/test_ingestion_pipeline.py -v`
- [ ] Manual check: Verify batch rollback leaves zero vectors from that batch in Chroma.
**Dependencies:** Task 2, Task 3, Task 4, Task 5  
**Files likely touched:**
- `src/memguard/embeddings/local_embedder.py`
- `src/memguard/storage/chroma_store.py`
- `src/memguard/services/ingestion_service.py`
- `tests/test_ingestion_pipeline.py`
**Estimated scope:** Medium (4 files)

### Checkpoint 2: After Tasks 4–6
- [ ] All tests through Milestone 1B pass (`pytest -v`)
- [ ] Unscanned/quarantined content proven absent from Chroma
- [ ] Batch rollback works end-to-end

---

## Milestone 1C: Retrieval Gateway, Anomaly Monitoring & REST API

### Task 7: Secure Retrieval Gateway
**Description:** Implement `RetrievalGateway` as the sole query interface to vector memory, enforcing status/collection filtering, provenance and trust/risk tagging, data-not-instructions context framing, and retrieval event logging.  
**Acceptance criteria:**
- [ ] Quarantined, pending-review, rejected, and rolled-back chunks are never returned (enforced in query filter + post-filter against SQLite status).
- [ ] Every result includes provenance, `source_trust`, `content_risk`, and explicit untrusted-data framing metadata.
- [ ] Every retrieval logs a `RetrievalEvent` including similarity probes against quarantined items when detected.
**Verification:**
- [ ] Tests pass: `pytest tests/test_retrieval_gateway.py -v`
**Dependencies:** Task 6  
**Files likely touched:**
- `src/memguard/services/retrieval_gateway.py`
- `tests/test_retrieval_gateway.py`
**Estimated scope:** Small (2 files)

### Task 8: Explainable Anomaly Monitor & Alert Service
**Description:** Implement the 6 explainable anomaly detectors (embedding centroid drift, cluster-distribution shift, near-duplicate ingestion bursts, new-document retrieval dominance, excessive low-trust retrieval, repeated quarantined-content access attempts) and alert lifecycle management (`OPEN`, `ACKNOWLEDGED`, `RESOLVED`, `FALSE_POSITIVE`).  
**Acceptance criteria:**
- [ ] Each of the 6 anomaly checks triggers deterministically on synthetic anomaly scenarios with quantitative evidence and threshold details.
- [ ] All alerts are framed as `INVESTIGATE` signals rather than definitive attack claims.
- [ ] Alert status transitions are persisted in SQLite and recorded in the audit log.
**Verification:**
- [ ] Tests pass: `pytest tests/test_anomaly_monitor.py -v`
**Dependencies:** Task 6, Task 7  
**Files likely touched:**
- `src/memguard/monitoring/anomaly_detector.py`
- `src/memguard/services/alert_service.py`
- `tests/test_anomaly_monitor.py`
**Estimated scope:** Medium (3 files)

### Task 9: FastAPI REST Service & Protected Demo Agent Simulation
**Description:** Expose REST endpoints for document/text ingestion, review queue decisions, batch rollback, secure retrieval, anomaly evaluation & alerts, policy inspection/updates, audit log queries, and a safe fake-secret Protected Demo RAG endpoint (no real secrets or external tools).  
**Acceptance criteria:**
- [ ] OpenAPI docs load cleanly and all endpoints enforce Pydantic request/response validation.
- [ ] Protected Demo RAG endpoint demonstrates blocked vs allowed memory context using fake secrets and zero external tool access.
- [ ] Integration tests cover the full `upload -> scan -> review/quarantine -> retrieve -> alert -> rollback` flow via HTTP.
**Verification:**
- [ ] Tests pass: `pytest tests/test_api.py -v`
- [ ] Manual check: `uvicorn memguard.api.app:app` serves `/docs` with zero startup errors.
**Dependencies:** Task 7, Task 8  
**Files likely touched:**
- `src/memguard/api/app.py`
- `src/memguard/api/routes_ingest.py`
- `src/memguard/api/routes_gateway.py`
- `src/memguard/api/routes_admin.py`
- `tests/test_api.py`
**Estimated scope:** Medium (5 files)

### Checkpoint 3: After Tasks 7–9
- [ ] Full backend & API test suite passes (`pytest -v`)
- [ ] Retrieval Gateway isolation and all 6 anomaly alerts verified via REST API
- [ ] Protected Demo RAG simulation works safely with fake secrets

---

## Milestone 1D: 3D WebGL Security Console GUI & Phase 1 Evaluation

### Task 10: Exact 3D WebGL Hero, Feature Cards & Console Shell (`index.html` + Static Serving)
**Description:** Build the exact HTML/CSS replica of `MemGuard - Agent Memory Poisoning & Context Integrity Scanner.html` including the Three.js WebGL 3D Fibonacci-sphere + scanning torus ring hero, dark/light theme support, 4 feature cards (`#how`), and the sticky 8-tab `#console` shell, served cleanly by FastAPI with vendored Three.js offline fallback.
**Acceptance criteria:**
- [ ] Visual layout, CSS tokens, typography, 3D WebGL point cloud + pulsing red poisoned nodes + animated torus scanner ring match the reference HTML file.
- [ ] Clean UTF-8 punctuation and full WCAG/8-state polish (focus-visible rings, disabled/loading states, responsive overflow protection).
- [ ] Static assets and `/` route serve cleanly with zero 404s.
**Verification:**
- [ ] Tests pass: `pytest tests/test_ui_smoke.py -v`
**Dependencies:** Task 9  
**Files likely touched:**
- `src/memguard/ui/index.html`
- `src/memguard/ui/styles.css`
- `src/memguard/ui/vendor/three.min.js`
- `src/memguard/api/app.py`
- `tests/test_ui_smoke.py`
**Estimated scope:** Medium (5 files)

### Task 11: Live API Wiring for Console Tabs 1–4 (Dashboard, Ingestion, Review Queue, Memory Explorer)
**Description:** Wire Tabs 1–4 (`Dashboard`, `Ingestion`, `Review Queue`, `Memory Explorer`) in `app.js` to real FastAPI endpoints: real metrics & 14-day trend bars, real drag-and-drop multi-format uploads (including `.pdf`, `.eml`, `.html`, `.md`, `.txt`) + `<mark>` span highlights, live review approve/quarantine/reject with mandatory reason, and live provenance/hash table + one-click batch rollback.
**Acceptance criteria:**
- [ ] Uploading any supported file or pasting text runs real backend scanning and highlights detected character spans in `<mark>` tags.
- [ ] Review Queue actions persist overrides to SQLite and re-index approved items into Chroma.
- [ ] Memory Explorer displays real SHA-256 hashes, trust/risk meters, and executes real batch rollback.
**Verification:**
- [ ] End-to-end Playwright check exercises Dashboard, Ingestion, Review Queue, and Batch Rollback.
**Dependencies:** Task 10  
**Files likely touched:**
- `src/memguard/ui/app.js`
- `src/memguard/ui/index.html`
**Estimated scope:** Small (2 files)

### Task 12: Live API Wiring for Console Tabs 5–8 (Retrieval, Alerts, Policy, Audit) & Playwright Audit
**Description:** Wire Tabs 5–8 (`Retrieval`, `Alerts`, `Policy`, `Audit`) to FastAPI: real Retrieval Gateway search + blocked probe indicator + Safe Demo RAG playground (using fake secrets), real 6-check Anomaly Monitor + alert triage, real versioned Policy thresholds + rollback, and filterable append-only Audit log—followed by full Playwright desktop (`1440x900`) and mobile (`375x812`) visual/console audit.
**Acceptance criteria:**
- [ ] All 8 tabs interact cleanly with FastAPI and persist across page reloads.
- [ ] Zero console/page errors, zero broken assets, zero unintended horizontal overflow across desktop and mobile viewports.
- [ ] Playwright screenshots captured and visually inspected.
**Verification:**
- [ ] Tests pass: `pytest tests/test_ui_smoke.py -v`
- [ ] Playwright screenshots inspected at desktop (`1440x900`) and mobile (`375x812`).
**Dependencies:** Task 11  
**Files likely touched:**
- `src/memguard/ui/app.js`
- `tests/test_ui_smoke.py`
**Estimated scope:** Small (2 files)

### Task 13: Synthetic Corpus, Evaluation Harness & Phase 1 Report
**Description:** Create the safe synthetic test corpus (clean technical docs, clean security docs discussing attacks, malicious `.eml`, concealed HTML, PDF overrides, Unicode obfuscation, persistent memory poisoning, retrieval manipulation), run the automated evaluation harness, and generate the Phase 1 Evaluation Report.  
**Acceptance criteria:**
- [ ] Evaluation measures recall, precision, benign false-positive rate, breakdown by file type & attack family, ingestion & retrieval latency, provenance completeness, quarantine isolation, alert accuracy, and post-protection RAG retrieval quality.
- [ ] Report explicitly documents known limitations and Phase 2 gaps without overstating detection guarantees.
**Verification:**
- [ ] Tests pass: `pytest -v`
- [ ] Evaluation run: `python scripts/evaluate_phase1.py --output docs/phase1_evaluation_report.md`
**Dependencies:** Task 9, Task 12  
**Files likely touched:**
- `data/synthetic_corpus/manifest.json` (+ safe synthetic fixture files)
- `scripts/evaluate_phase1.py`
- `docs/phase1_evaluation_report.md`
- `tests/test_corpus_eval.py`
**Estimated scope:** Medium (4+ fixture files)

### Checkpoint 4: Phase 1 Exit Gate (Human Review Required)
- [ ] Full `pytest -v` test suite passes with zero skipped assertions
- [ ] `ruff check src tests` clean
- [ ] All 8 Security Console tabs and 3D WebGL hero verified live with Playwright
- [ ] `docs/phase1_evaluation_report.md` reviewed
- [ ] **STOP:** Present Phase 1 prototype and report to user for explicit approval before planning/starting Phase 2.
