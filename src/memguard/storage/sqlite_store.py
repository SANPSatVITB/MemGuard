"""SQLite metadata, provenance, policy, and append-only audit store."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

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
    Finding,
    IngestionBatch,
    InputFormat,
    PolicyConfig,
    Provenance,
    RetrievalEvent,
    Severity,
)


def _dt_to_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _iso_to_dt(raw: str) -> datetime:
    return datetime.fromisoformat(raw)


class SQLiteMetadataStore:
    """Thread-safe SQLite store implementing the Phase 1 MetadataStore protocol."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        schema_path = Path(__file__).with_name("schema.sql")
        schema_sql = schema_path.read_text(encoding="utf-8")
        with self._conn() as conn:
            conn.executescript(schema_sql)
            row = conn.execute("SELECT COUNT(*) AS c FROM policies").fetchone()
            if row and row["c"] == 0:
                baseline = PolicyConfig(version=1, notes="baseline")
                conn.execute(
                    "INSERT INTO policies (version, policy_json, is_active, created_at) "
                    "VALUES (?, ?, 1, ?)",
                    (baseline.version, baseline.model_dump_json(), _dt_to_iso(baseline.created_at)),
                )

    def create_batch(self, batch: IngestionBatch) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO batches (batch_id, collection, uploader, status, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    batch.batch_id,
                    batch.collection,
                    batch.uploader,
                    batch.status,
                    _dt_to_iso(batch.created_at),
                ),
            )

    def list_batches(self, limit: int = 100) -> list[IngestionBatch]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM batches ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            IngestionBatch(
                batch_id=r["batch_id"],
                collection=r["collection"],
                uploader=r["uploader"],
                status=r["status"],
                created_at=_iso_to_dt(r["created_at"]),
            )
            for r in rows
        ]

    def save_document(self, document: DocumentRecord, chunks: list[ChunkRecord]) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO documents (
                    doc_id, batch_id, collection, filename, source_uri, uploader,
                    input_format, document_sha256, raw_archive_path, source_trust,
                    content_risk, max_severity, decision, status, policy_version,
                    decision_reason, extracted_text, extraction_metadata_json,
                    findings_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    document.doc_id,
                    document.batch_id,
                    document.collection,
                    document.filename,
                    document.source_uri,
                    document.uploader,
                    document.input_format.value,
                    document.document_sha256,
                    document.raw_archive_path,
                    document.source_trust,
                    document.content_risk,
                    document.max_severity.value,
                    document.decision.value,
                    document.status.value,
                    document.policy_version,
                    document.decision_reason,
                    document.extracted_text,
                    document.extraction_metadata.model_dump_json(),
                    json.dumps([f.model_dump(mode="json") for f in document.findings]),
                    _dt_to_iso(document.created_at),
                ),
            )
            for chunk in chunks:
                conn.execute(
                    """
                    INSERT INTO chunks (
                        chunk_id, doc_id, batch_id, collection, chunk_index,
                        char_start, char_end, text, chunk_sha256, source_uri,
                        uploader, source_trust, content_risk, status,
                        findings_json, provenance_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        chunk.chunk_id,
                        chunk.doc_id,
                        chunk.batch_id,
                        chunk.collection,
                        chunk.chunk_index,
                        chunk.char_start,
                        chunk.char_end,
                        chunk.text,
                        chunk.chunk_sha256,
                        chunk.source_uri,
                        chunk.uploader,
                        chunk.source_trust,
                        chunk.content_risk,
                        chunk.status.value,
                        json.dumps([f.model_dump(mode="json") for f in chunk.findings]),
                        chunk.provenance.model_dump_json(),
                        _dt_to_iso(chunk.created_at),
                    ),
                )

    def _row_to_document(self, r: sqlite3.Row) -> DocumentRecord:
        findings = [Finding.model_validate(item) for item in json.loads(r["findings_json"])]
        meta = ExtractionMetadata.model_validate_json(r["extraction_metadata_json"])
        return DocumentRecord(
            doc_id=r["doc_id"],
            batch_id=r["batch_id"],
            collection=r["collection"],
            filename=r["filename"],
            source_uri=r["source_uri"],
            uploader=r["uploader"],
            input_format=InputFormat(r["input_format"]),
            document_sha256=r["document_sha256"],
            raw_archive_path=r["raw_archive_path"],
            source_trust=r["source_trust"],
            content_risk=r["content_risk"],
            max_severity=Severity(r["max_severity"]),
            decision=Decision(r["decision"]),
            status=ChunkStatus(r["status"]),
            policy_version=r["policy_version"],
            decision_reason=r["decision_reason"],
            extracted_text=r["extracted_text"],
            extraction_metadata=meta,
            findings=findings,
            created_at=_iso_to_dt(r["created_at"]),
        )

    def _row_to_chunk(self, r: sqlite3.Row) -> ChunkRecord:
        findings = [Finding.model_validate(item) for item in json.loads(r["findings_json"])]
        prov = Provenance.model_validate_json(r["provenance_json"])
        return ChunkRecord(
            chunk_id=r["chunk_id"],
            doc_id=r["doc_id"],
            batch_id=r["batch_id"],
            collection=r["collection"],
            chunk_index=r["chunk_index"],
            char_start=r["char_start"],
            char_end=r["char_end"],
            text=r["text"],
            chunk_sha256=r["chunk_sha256"],
            source_uri=r["source_uri"],
            uploader=r["uploader"],
            source_trust=r["source_trust"],
            content_risk=r["content_risk"],
            status=ChunkStatus(r["status"]),
            findings=findings,
            provenance=prov,
            created_at=_iso_to_dt(r["created_at"]),
        )

    def get_document(self, doc_id: str) -> DocumentRecord | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM documents WHERE doc_id = ?", (doc_id,)).fetchone()
        return self._row_to_document(row) if row else None

    def list_documents(
        self,
        status: ChunkStatus | None = None,
        collection: str | None = None,
        limit: int = 100,
    ) -> list[DocumentRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if collection is not None:
            clauses.append("collection = ?")
            params.append(collection)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM documents {where_sql} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [self._row_to_document(r) for r in rows]

    def list_chunks(
        self,
        status: ChunkStatus | None = None,
        collection: str | None = None,
        batch_id: str | None = None,
        limit: int = 200,
    ) -> list[ChunkRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if collection is not None:
            clauses.append("collection = ?")
            params.append(collection)
        if batch_id is not None:
            clauses.append("batch_id = ?")
            params.append(batch_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM chunks {where_sql} ORDER BY created_at DESC, chunk_index ASC LIMIT ?",
                params,
            ).fetchall()
        return [self._row_to_chunk(r) for r in rows]

    def get_chunks_by_ids(self, chunk_ids: list[str]) -> list[ChunkRecord]:
        if not chunk_ids:
            return []
        placeholders = ",".join("?" for _ in chunk_ids)
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM chunks WHERE chunk_id IN ({placeholders})",
                chunk_ids,
            ).fetchall()
        by_id = {r["chunk_id"]: self._row_to_chunk(r) for r in rows}
        return [by_id[cid] for cid in chunk_ids if cid in by_id]

    def update_document_decision(
        self,
        doc_id: str,
        decision: Decision,
        status: ChunkStatus,
        reason: str,
        review_entry: dict[str, Any],
    ) -> DocumentRecord | None:
        with self._conn() as conn:
            doc_row = conn.execute("SELECT * FROM documents WHERE doc_id = ?", (doc_id,)).fetchone()
            if not doc_row:
                return None
            conn.execute(
                "UPDATE documents SET decision = ?, status = ?, decision_reason = ? WHERE doc_id = ?",
                (decision.value, status.value, reason, doc_id),
            )
            chunk_rows = conn.execute(
                "SELECT chunk_id, provenance_json FROM chunks WHERE doc_id = ?", (doc_id,)
            ).fetchall()
            for cr in chunk_rows:
                prov = Provenance.model_validate_json(cr["provenance_json"])
                prov.review_history.append(review_entry)
                conn.execute(
                    "UPDATE chunks SET status = ?, provenance_json = ? WHERE chunk_id = ?",
                    (status.value, prov.model_dump_json(), cr["chunk_id"]),
                )
            updated = conn.execute("SELECT * FROM documents WHERE doc_id = ?", (doc_id,)).fetchone()
        return self._row_to_document(updated) if updated else None

    def mark_batch_rolled_back(self, batch_id: str) -> int:
        with self._conn() as conn:
            conn.execute(
                "UPDATE batches SET status = 'rolled_back' WHERE batch_id = ?",
                (batch_id,),
            )
            conn.execute(
                "UPDATE documents SET status = ? WHERE batch_id = ?",
                (ChunkStatus.ROLLED_BACK.value, batch_id),
            )
            cur = conn.execute(
                "UPDATE chunks SET status = ? WHERE batch_id = ?",
                (ChunkStatus.ROLLED_BACK.value, batch_id),
            )
            return cur.rowcount

    def save_retrieval_event(self, event: RetrievalEvent) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO retrieval_events (
                    event_id, query, collection, session_id,
                    returned_chunk_ids_json, blocked_chunk_ids_json,
                    low_trust_hit_count, total_hit_count, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.query,
                    event.collection,
                    event.session_id,
                    json.dumps(event.returned_chunk_ids),
                    json.dumps(event.blocked_chunk_ids),
                    event.low_trust_hit_count,
                    event.total_hit_count,
                    _dt_to_iso(event.created_at),
                ),
            )

    def list_retrieval_events(self, limit: int = 100) -> list[RetrievalEvent]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM retrieval_events ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            RetrievalEvent(
                event_id=r["event_id"],
                query=r["query"],
                collection=r["collection"],
                session_id=r["session_id"],
                returned_chunk_ids=json.loads(r["returned_chunk_ids_json"]),
                blocked_chunk_ids=json.loads(r["blocked_chunk_ids_json"]),
                low_trust_hit_count=r["low_trust_hit_count"],
                total_hit_count=r["total_hit_count"],
                created_at=_iso_to_dt(r["created_at"]),
            )
            for r in rows
        ]

    def save_alert(self, alert: AlertRecord) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO alerts (
                    alert_id, kind, severity, status, summary,
                    evidence_json, notice, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.alert_id,
                    alert.kind.value,
                    alert.severity.value,
                    alert.status.value,
                    alert.summary,
                    json.dumps(alert.evidence),
                    alert.notice,
                    _dt_to_iso(alert.created_at),
                    _dt_to_iso(alert.updated_at),
                ),
            )

    def list_alerts(
        self, status: AlertStatus | None = None, limit: int = 100
    ) -> list[AlertRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM alerts {where_sql} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [
            AlertRecord(
                alert_id=r["alert_id"],
                kind=AlertKind(r["kind"]),
                severity=Severity(r["severity"]),
                status=AlertStatus(r["status"]),
                summary=r["summary"],
                evidence=json.loads(r["evidence_json"]),
                notice=r["notice"],
                created_at=_iso_to_dt(r["created_at"]),
                updated_at=_iso_to_dt(r["updated_at"]),
            )
            for r in rows
        ]

    def update_alert_status(self, alert_id: str, status: AlertStatus) -> AlertRecord | None:
        now = datetime.now(timezone.utc)
        with self._conn() as conn:
            cur = conn.execute(
                "UPDATE alerts SET status = ?, updated_at = ? WHERE alert_id = ?",
                (status.value, _dt_to_iso(now), alert_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
        if not row:
            return None
        return AlertRecord(
            alert_id=row["alert_id"],
            kind=AlertKind(row["kind"]),
            severity=Severity(row["severity"]),
            status=AlertStatus(row["status"]),
            summary=row["summary"],
            evidence=json.loads(row["evidence_json"]),
            notice=row["notice"],
            created_at=_iso_to_dt(row["created_at"]),
            updated_at=_iso_to_dt(row["updated_at"]),
        )

    def get_active_policy(self) -> PolicyConfig:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT policy_json FROM policies WHERE is_active = 1 ORDER BY version DESC LIMIT 1"
            ).fetchone()
        if not row:
            return PolicyConfig(version=1)
        return PolicyConfig.model_validate_json(row["policy_json"])

    def save_policy(self, policy: PolicyConfig) -> PolicyConfig:
        with self._conn() as conn:
            row = conn.execute("SELECT COALESCE(MAX(version), 0) AS mv FROM policies").fetchone()
            next_ver = int(row["mv"]) + 1 if row else 1
            new_policy = policy.model_copy(update={"version": next_ver})
            conn.execute("UPDATE policies SET is_active = 0")
            conn.execute(
                "INSERT INTO policies (version, policy_json, is_active, created_at) "
                "VALUES (?, ?, 1, ?)",
                (
                    new_policy.version,
                    new_policy.model_dump_json(),
                    _dt_to_iso(new_policy.created_at),
                ),
            )
        return new_policy

    def activate_policy_version(self, version: int) -> PolicyConfig | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT policy_json FROM policies WHERE version = ?", (version,)
            ).fetchone()
            if not row:
                return None
            conn.execute("UPDATE policies SET is_active = 0")
            conn.execute("UPDATE policies SET is_active = 1 WHERE version = ?", (version,))
            return PolicyConfig.model_validate_json(row["policy_json"])

    def list_policies(self) -> list[PolicyConfig]:
        with self._conn() as conn:
            rows = conn.execute("SELECT policy_json FROM policies ORDER BY version DESC").fetchall()
        return [PolicyConfig.model_validate_json(r["policy_json"]) for r in rows]

    def append_audit_event(self, event: AuditEvent) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO audit_events "
                "(event_id, kind, actor, target_id, message, details_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    event.event_id,
                    event.kind.value,
                    event.actor,
                    event.target_id,
                    event.message,
                    json.dumps(event.details),
                    _dt_to_iso(event.created_at),
                ),
            )

    def list_audit_events(
        self, kind: str | None = None, limit: int = 200
    ) -> list[AuditEvent]:
        with self._conn() as conn:
            if kind:
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE kind = ? ORDER BY created_at DESC LIMIT ?",
                    (kind, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_events ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [
            AuditEvent(
                event_id=r["event_id"],
                kind=AuditEventKind(r["kind"]),
                actor=r["actor"],
                target_id=r["target_id"],
                message=r["message"],
                details=json.loads(r["details_json"]),
                created_at=_iso_to_dt(r["created_at"]),
            )
            for r in rows
        ]
