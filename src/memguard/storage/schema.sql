PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS batches (
    batch_id TEXT PRIMARY KEY,
    collection TEXT NOT NULL,
    uploader TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS documents (
    doc_id TEXT PRIMARY KEY,
    batch_id TEXT NOT NULL,
    collection TEXT NOT NULL,
    filename TEXT NOT NULL,
    source_uri TEXT NOT NULL,
    uploader TEXT NOT NULL,
    input_format TEXT NOT NULL,
    document_sha256 TEXT NOT NULL,
    raw_archive_path TEXT NOT NULL,
    source_trust INTEGER NOT NULL,
    content_risk INTEGER NOT NULL,
    max_severity TEXT NOT NULL,
    decision TEXT NOT NULL,
    status TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    decision_reason TEXT NOT NULL,
    extracted_text TEXT NOT NULL,
    extraction_metadata_json TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (batch_id) REFERENCES batches(batch_id)
);

CREATE INDEX IF NOT EXISTS idx_documents_batch ON documents(batch_id);
CREATE INDEX IF NOT EXISTS idx_documents_status ON documents(status);
CREATE INDEX IF NOT EXISTS idx_documents_collection ON documents(collection);

CREATE TABLE IF NOT EXISTS chunks (
    chunk_id TEXT PRIMARY KEY,
    doc_id TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    collection TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    char_start INTEGER NOT NULL,
    char_end INTEGER NOT NULL,
    text TEXT NOT NULL,
    chunk_sha256 TEXT NOT NULL,
    source_uri TEXT NOT NULL,
    uploader TEXT NOT NULL,
    source_trust INTEGER NOT NULL,
    content_risk INTEGER NOT NULL,
    status TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    provenance_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (doc_id) REFERENCES documents(doc_id)
);

CREATE INDEX IF NOT EXISTS idx_chunks_doc ON chunks(doc_id);
CREATE INDEX IF NOT EXISTS idx_chunks_batch ON chunks(batch_id);
CREATE INDEX IF NOT EXISTS idx_chunks_status ON chunks(status);
CREATE INDEX IF NOT EXISTS idx_chunks_collection ON chunks(collection);

CREATE TABLE IF NOT EXISTS retrieval_events (
    event_id TEXT PRIMARY KEY,
    query TEXT NOT NULL,
    collection TEXT NOT NULL,
    session_id TEXT NOT NULL,
    returned_chunk_ids_json TEXT NOT NULL,
    blocked_chunk_ids_json TEXT NOT NULL,
    low_trust_hit_count INTEGER NOT NULL,
    total_hit_count INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    notice TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policies (
    version INTEGER PRIMARY KEY,
    policy_json TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    actor TEXT NOT NULL,
    target_id TEXT NOT NULL,
    message TEXT NOT NULL,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);
