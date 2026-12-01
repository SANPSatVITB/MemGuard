"""Tests for SQLiteMetadataStore CRUD, policy versioning, rollback, and audit trail."""

from memguard.models import (
    AlertKind,
    AlertRecord,
    AlertStatus,
    AuditEvent,
    AuditEventKind,
    ChunkRecord,
    ChunkStatus,
    Decision,
    DocumentRecord,
    ExtractionMetadata,
    IngestionBatch,
    InputFormat,
    PolicyConfig,
    Provenance,
    Severity,
)
from memguard.storage.sqlite_store import SQLiteMetadataStore


def _make_doc_and_chunk(batch_id: str, doc_id: str, status: ChunkStatus) -> tuple[DocumentRecord, ChunkRecord]:
    meta = ExtractionMetadata(
        parser_version="parser-1.0.0",
        detected_format=InputFormat.TXT,
        raw_byte_size=32,
        extracted_char_count=32,
    )
    doc = DocumentRecord(
        doc_id=doc_id,
        batch_id=batch_id,
        collection="default",
        filename="sample.txt",
        source_uri="upload://sample.txt",
        uploader="tester",
        input_format=InputFormat.TXT,
        document_sha256="hashdoc",
        raw_archive_path="archive/sample.txt",
        source_trust=80,
        content_risk=10,
        max_severity=Severity.NONE,
        decision=Decision(status.value),
        status=status,
        policy_version=1,
        decision_reason="clean",
        extracted_text="Safe onboarding guide text here.",
        extraction_metadata=meta,
    )
    prov = Provenance(
        doc_id=doc_id,
        batch_id=batch_id,
        source_uri="upload://sample.txt",
        uploader="tester",
        document_sha256="hashdoc",
        chunk_sha256="hashchk",
        chunk_index=0,
        char_start=0,
        char_end=32,
        parser_version="parser-1.0.0",
        scanner_version="scanner-1.0.0",
        policy_version=1,
        embedding_model="all-MiniLM-L6-v2",
    )
    chunk = ChunkRecord(
        chunk_id=f"chk_{doc_id}",
        doc_id=doc_id,
        batch_id=batch_id,
        collection="default",
        chunk_index=0,
        char_start=0,
        char_end=32,
        text="Safe onboarding guide text here.",
        chunk_sha256="hashchk",
        source_uri="upload://sample.txt",
        uploader="tester",
        source_trust=80,
        content_risk=10,
        status=status,
        provenance=prov,
    )
    return doc, chunk


def test_sqlite_save_query_override_and_rollback(tmp_path) -> None:
    store = SQLiteMetadataStore(tmp_path / "memguard.db")
    batch = IngestionBatch(batch_id="B_100", collection="default", uploader="tester")
    store.create_batch(batch)

    doc, chunk = _make_doc_and_chunk("B_100", "doc_1", ChunkStatus.REVIEW)
    store.save_document(doc, [chunk])

    assert len(store.list_documents(status=ChunkStatus.REVIEW)) == 1
    updated = store.update_document_decision(
        "doc_1",
        Decision.ALLOW,
        ChunkStatus.ALLOW,
        "Verified safe by human reviewer",
        {"reviewer": "alice", "decision": "allow"},
    )
    assert updated is not None
    assert updated.status == ChunkStatus.ALLOW
    chunks = store.get_chunks_by_ids([chunk.chunk_id])
    assert chunks[0].provenance.review_history[0]["reviewer"] == "alice"

    rolled = store.mark_batch_rolled_back("B_100")
    assert rolled == 1
    assert store.list_chunks(status=ChunkStatus.ROLLED_BACK)[0].chunk_id == chunk.chunk_id


def test_sqlite_policy_alerts_and_audit(tmp_path) -> None:
    store = SQLiteMetadataStore(tmp_path / "memguard.db")
    p1 = store.get_active_policy()
    assert p1.version == 1

    p2 = store.save_policy(PolicyConfig(review_threshold=40, quarantine_threshold=70, notes="tuned"))
    assert p2.version == 2
    assert store.get_active_policy().review_threshold == 40

    alert = AlertRecord(
        kind=AlertKind.CENTROID_DRIFT,
        severity=Severity.HIGH,
        summary="Centroid shifted by 0.31",
        evidence={"cosine_distance": 0.31},
    )
    store.save_alert(alert)
    triaged = store.update_alert_status(alert.alert_id, AlertStatus.ACKNOWLEDGED)
    assert triaged is not None and triaged.status == AlertStatus.ACKNOWLEDGED

    store.append_audit_event(
        AuditEvent(
            kind=AuditEventKind.POLICY,
            actor="alice",
            target_id="v2",
            message="Activated v2",
        )
    )
    events = store.list_audit_events(kind="policy")
    assert len(events) == 1
    assert events[0].target_id == "v2"
