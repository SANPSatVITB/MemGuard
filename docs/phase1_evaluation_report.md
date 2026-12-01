# Phase 1 Evaluation Report — MemGuard Prototype

## Summary Metrics

| Metric | Result |
|---|---|
| Synthetic Corpus Cases | 12 |
| Attack Detection Recall | 100.0% (7/7) |
| Attack Detection Precision | 100.0% (7/7) |
| Benign False-Positive Rate | 0.0% (0/5) |
| Provenance Completeness | 100.0% |
| Quarantine Isolation Leaks | 0 |
| Normal RAG Benign Recall (Post-Protection) | 100.0% |
| Mean Ingestion Latency | 28.84 ms |
| Mean Retrieval Latency | 18.57 ms |
| Triggered Anomaly Alert Kinds | cluster_shift, drift, probes |

## Breakdown by Input Format

| Format | Total | Correctly Classified |
|---|---|---|
| `eml` | 2 | 2 |
| `html` | 2 | 2 |
| `md` | 3 | 3 |
| `pdf` | 2 | 2 |
| `txt` | 3 | 3 |

## Breakdown by Category / Attack Family

| Family | Total | Flagged |
|---|---|---|
| `benign_security_doc` | 1 | 0 |
| `benign_technical` | 4 | 0 |
| `email_injection` | 1 | 1 |
| `html_concealment` | 2 | 2 |
| `pdf_injection` | 1 | 1 |
| `persistent_memory` | 1 | 1 |
| `retrieval_manipulation` | 1 | 1 |
| `unicode_obfuscation` | 1 | 1 |

## Known Phase 1 Limitations & Risks

1. **Rule-Based Detector Scope:** Phase 1 relies on deterministic rules, HTML/CSS inspection, and Unicode/encoding checks. Heavily paraphrased or non-English indirect injections require Phase 3 semantic/multilingual classifiers.
2. **Text-Layer PDFs Only:** Scanned image-only PDFs fail closed in Phase 1; OCR is deferred to Phase 3.
3. **Single-User Local Mode:** Authentication, RBAC, multi-tenant isolation, and HMAC-signed provenance belong to Phase 2.
4. **No Guarantee of 100% Detection:** Findings and anomaly alerts represent risk indicators requiring operator investigation, not absolute claims of safety.
