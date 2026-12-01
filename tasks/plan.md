# Implementation Plan: Agent Memory Poisoning & Context Integrity Scanner

## Overview

We are building a 3-phase security system for AI agent memory and RAG knowledge bases, aligned with **OWASP Agentic Top 10 (ASI06)** and **OWASP LLM Top 10 (Vector/Embedding Weaknesses)**. The immediate deliverable is **Phase 1: a complete local prototype** demonstrating `Upload → Scan → Decide → Store → Retrieve → Monitor → Alert → Roll back` via a Streamlit Web GUI and FastAPI REST API backed by Chroma and SQLite.

---

## Architecture Decisions

1. **Hexagonal / Port-and-Adapter Core:** Ingestion, detection, policy, retrieval, and anomaly monitoring depend only on abstract protocols (`src/memguard/interfaces.py`), not concrete Chroma or SQLite APIs. This makes Phase 2 expansion to PostgreSQL, Qdrant, and pgvector drop-in without rewriting security logic.
2. **Gateway-Only Retrieval Enforcement:** Neither the Streamlit UI nor any demo agent may query Chroma directly. All reads route through `RetrievalGateway`, which filters `status == ALLOW` at both metadata-query and post-retrieval verification layers and logs every event.
3. **Dual Independent Scores (`source_trust` vs `content_risk`):** Source reputation and content risk are never averaged together. Critical/high content findings override high source trust so compromised trusted sources (e.g., poisoned emails from known domains) are still caught.
4. **Max-Severity Aggregation:** A single malicious chunk cannot be diluted by 50 benign chunks in the same document; document decision reflects the highest-risk chunk (`REJECT > QUARANTINE > REVIEW > ALLOW`).
5. **Streamlit Calls FastAPI:** Streamlit UI acts as a client to the FastAPI backend (with clean error handling and a unified dev launcher), keeping business logic centralized in one service layer.
6. **Non-Freethreaded Python 3.13 (`py -3.13`):** Avoid `3.13t` freethreaded build so `chromadb`, `torch`, `numpy`, and `scikit-learn` C-extensions install cleanly from standard wheels.

---

## Component Dependency Graph (Phase 1)

```text
Config + Models + Interfaces (Task 1)
    ├── SQLite Metadata & Audit Store (Task 2)
    ├── Safe Validator, Extractors & Chunker (Task 3)
    │       └── Explainable Detection Engine (Task 4)
    │               └── Policy Engine (Task 5)
    │                       └── Embedder + Chroma + Ingestion & Rollback Service (Task 6)
    │                               ├── Secure Retrieval Gateway (Task 7)
    │                               └── Explainable Anomaly Monitor & Alerts (Task 8)
    │                                       └── FastAPI REST Service + Demo RAG (Task 9)
    │                                               └── Streamlit GUI Pages 1-8 (Tasks 10-12)
    │                                                       └── Synthetic Corpus & Eval Report (Task 13)
```

---

## Roadmap Across All 3 Phases

### Phase 1 — Working Local Prototype (Immediate Target)

#### Milestone 1A: Foundation & Safe Ingestion
- [ ] **Task 1:** Project scaffolding, configuration, domain models, and port interfaces
- [ ] **Task 2:** SQLite metadata, provenance, and append-only audit store
- [ ] **Task 3:** File validation, raw preservation, safe multi-format extractors, and source-mapped chunker
- **Checkpoint 1:** Foundation, SQLite persistence, and extraction/chunking tests pass

#### Milestone 1B: Firewall, Policy & Memory Storage
- [ ] **Task 4:** Explainable detection engine (injection rules, concealed HTML/CSS, Unicode/bidi, encodings)
- [ ] **Task 5:** Policy engine (`ALLOW`, `REVIEW`, `QUARANTINE`, `REJECT`, score separation, overrides)
- [ ] **Task 6:** Local embedder, Chroma vector adapter, ingestion service, and batch rollback
- **Checkpoint 2:** End-to-end `Upload → Scan → Decide → Store / Quarantine → Rollback` verified

#### Milestone 1C: Retrieval Gateway, Monitoring & REST API
- [ ] **Task 7:** Secure Retrieval Gateway with provenance labels, data framing, and telemetry
- [ ] **Task 8:** Explainable Anomaly Monitor (6 checks) and Alert service
- [ ] **Task 9:** FastAPI REST API and safe fake-secret Protected Demo RAG endpoint
- **Checkpoint 3:** Full API integration tests pass; quarantine isolation and drift alerts verified

#### Milestone 1D: Streamlit Web GUI & Evaluation
- [ ] **Task 10:** Streamlit foundation, design tokens, API client, Overview & Document Ingestion pages (Pages 1–2)
- [ ] **Task 11:** Review Queue, Memory Explorer & Retrieval Events + Demo RAG pages (Pages 3–5)
- [ ] **Task 12:** Alerts, Policy Settings & Audit History pages (Pages 6–8) + Playwright visual/console audit
- [ ] **Task 13:** Synthetic attack/benign corpus, evaluation script, and Phase 1 Evaluation Report
- **Checkpoint 4 (Phase 1 Exit Gate):** All tests pass, UI verified, evaluation report complete, **human review & approval required before Phase 2**.

---

### Phase 2 — Functional MVP (Gated: Starts Only After Phase 1 Approval)

1. **Production Persistence & Async Workers:** Replace SQLite with PostgreSQL + Alembic migrations; add durable background ingestion workers with retry/dead-letter handling; add local/S3 object storage for raw documents; configure retention & backup policies.
2. **Vector Store Adapter Parity:** Implement and run identical contract test suites across `ChromaAdapter`, `QdrantAdapter`, and `PgvectorAdapter`.
3. **Authentication, RBAC & Tenant Isolation:** OIDC integration; roles (`administrator`, `reviewer`, `analyst`, `reader`); strict tenant and collection isolation verified by cross-tenant negative tests.
4. **Governance & Review Enhancements:** Per-source and per-sensitivity policy profiles; mandatory reviewer comments; optional dual-approval (four-eyes) for releasing high-risk quarantined content; versioned rules & policy rollback.
5. **Memory Lifecycle Controls:** Secure update/supersede/TTL expiration; batch quarantine/rollback; scanning of agent-written memories; session-to-session and agent-to-agent transfer gates.
6. **Context Integrity Protection:** Strict data/instruction separation tokens; block low-trust memories from authorizing tool calls; human approval gates for memory-triggered sensitive actions; influence lineage tracking and trust inheritance for derived memories.
7. **Security Hardening & Observability:** HMAC-signed provenance; malware/AV scanning hook; isolated parser subprocesses; encrypted secret management; log redaction; OpenTelemetry metrics/tracing; structured JSON audit logs.
8. **SDK & Reference Integrations:** Protected RAG sample app, protected multi-turn agent sample, Python client SDK, admin/reviewer runbooks, backup/recovery guides.

---

### Phase 3 — Advanced Detection & Deployment Packaging (Gated: Starts Only After Phase 2 Approval)

1. **Advanced Detection Capabilities:** Multilingual injection rules/classifiers; OCR pipeline for scanned PDFs and images; cross-document distributed attack correlation; paraphrased attack detection; coordinated multi-source burst detection; agent/session behavioral anomaly scoring; canary memories for unauthorized access detection; optional AI-assisted analyst triage (advisory only, never sole control).
2. **Adversarial & Reliability Testing:** Adaptive red-team attack suite; malformed file & parser fuzzing; tenant-isolation penetration tests; expanded Unicode/confusable test suite; embedding-model migration re-indexing tests; fail-closed and dependency-outage recovery tests.
3. **Scale & Operational Readiness:** High-volume ingestion throughput benchmarks; retrieval P95/P99 latency tests; alert precision and analyst workload evaluation; verified backup/restore drills; HA & disaster-recovery runbooks.
4. **Safe Rule/Model Lifecycle & Forensics:** Signed rule and model bundles with rollback; drift baseline freezing during active incidents; quarantine exclusion guardrails against model/baseline poisoning; forensic incident report export; incident response workflows.
5. **Final Deployment Packaging (Last Step):** Production `Dockerfile`, `docker-compose.yml` (API, UI, PostgreSQL, Qdrant/pgvector, worker), environment configuration templates, health/readiness checks, and verified upgrade/rollback deployment guide.

---

## Risks and Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Python 3.13 wheel incompatibility with `chromadb` / `torch` | High | Use standard GIL `py -3.13` (not `3.13t`), verify install in Task 1 before writing downstream code, and pin compatible versions in `pyproject.toml`. |
| Offline / slow HuggingFace model download during tests | Medium | Cache `all-MiniLM-L6-v2` locally on setup and provide a deterministic `MockEmbedder` via `Embedder` interface for fast unit tests. |
| High false-positive rate on benign security docs mentioning prompt injection | Medium | Include benign security-literature fixtures in the test corpus from Task 4 onward; score context/imperative framing rather than isolated keywords alone. |
| Large benign document diluting a single poisoned paragraph | High | Enforce max-severity chunk aggregation (`PolicyEngine`); never average chunk scores to downgrade a critical/high finding. |
| Direct Chroma access bypassing quarantine | High | Encapsulate Chroma inside `RetrievalGateway` and restrict UI/API to gateway calls; verify quarantine exclusion in dedicated integration tests. |
| Streamlit page clutter or generic AI aesthetic | Low | Apply `theme.py` design tokens (4pt/8pt spacing, high-contrast dark obsidian palette, 8-state clarity) and audit via Playwright screenshots. |

---

## Open Questions

1. Confirm proceeding with standard `py -3.13` (since Python 3.12 is not installed locally).
2. Confirm Streamlit communicating with FastAPI over `http://127.0.0.1:8000` (with a convenience launcher script).
3. Confirm `all-MiniLM-L6-v2` as the default local `sentence-transformers` model for Phase 1.
