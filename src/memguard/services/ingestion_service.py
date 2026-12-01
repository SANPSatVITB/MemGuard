"""End-to-end ingestion firewall, provenance tagging, review overrides, and batch rollback."""

from __future__ import annotations

from memguard.config import Settings
from memguard.ingestion.chunker import chunk_text
from memguard.ingestion.extractors import extract_document
from memguard.interfaces import Detector, Embedder, MetadataStore, PolicyEngine, VectorStoreAdapter
from memguard.models import (
    AuditEvent,
    AuditEventKind,
    ChunkRecord,
    ChunkStatus,
    Decision,
    DocumentRecord,
    DocumentScanResult,
    IngestionBatch,
    InputFormat,
    Provenance,
    ReviewActionRequest,
    new_id,
)


class IngestionService:
    """Coordinates validate -> extract -> chunk -> scan -> policy -> store & rollback."""

    def __init__(
        self,
        settings: Settings,
        metadata_store: MetadataStore,
        vector_store: VectorStoreAdapter,
        detector: Detector,
        policy_engine: PolicyEngine,
        embedder: Embedder,
    ) -> None:
        self.settings = settings
        self.metadata_store = metadata_store
        self.vector_store = vector_store
        self.detector = detector
        self.policy_engine = policy_engine
        self.embedder = embedder

    def ingest_bytes(
        self,
        filename: str,
        raw_bytes: bytes,
        source_uri: str | None = None,
        source_trust: int = 50,
        collection: str | None = None,
        uploader: str | None = None,
        batch_id: str | None = None,
        explicit_format: InputFormat | None = None,
    ) -> tuple[DocumentRecord, DocumentScanResult]:
        """Validate, extract, scan, apply policy, and conditionally embed content."""
        col = collection or self.settings.default_collection
        actor = uploader or self.settings.default_uploader
        b_id = batch_id or new_id("B")
        self.metadata_store.create_batch(
            IngestionBatch(batch_id=b_id, collection=col, uploader=actor)
        )

        extracted = extract_document(
            filename=filename,
            raw_bytes=raw_bytes,
            source_uri=source_uri or f"upload://{filename}",
            archive_dir=self.settings.archive_dir,
            max_file_bytes=self.settings.max_file_bytes,
            explicit_format=explicit_format,
        )
        chunks = chunk_text(
            extracted.text,
            chunk_size=self.settings.chunk_size,
            chunk_overlap=self.settings.chunk_overlap,
        )
        doc_id = new_id("doc")
        scan_result = self.detector.scan_document(doc_id, extracted, chunks)
        policy = self.metadata_store.get_active_policy()
        evaluation = self.policy_engine.evaluate(scan_result, source_trust, policy)

        doc_status = ChunkStatus(evaluation.decision.value)
        all_findings = list(scan_result.raw_findings)
        for cr in scan_result.chunk_results:
            all_findings.extend(cr.findings)

        doc_record = DocumentRecord(
            doc_id=doc_id,
            batch_id=b_id,
            collection=col,
            filename=extracted.filename,
            source_uri=extracted.source_uri,
            uploader=actor,
            input_format=extracted.input_format,
            document_sha256=extracted.raw_sha256,
            raw_archive_path=extracted.raw_archive_path,
            source_trust=source_trust,
            content_risk=evaluation.content_risk,
            max_severity=evaluation.max_severity,
            decision=evaluation.decision,
            status=doc_status,
            policy_version=evaluation.policy_version,
            decision_reason=evaluation.reason,
            extracted_text=extracted.text,
            extraction_metadata=extracted.metadata,
            findings=all_findings,
        )

        chunk_records: list[ChunkRecord] = []
        for cr in scan_result.chunk_results:
            summary = [f"{f.rule_id}:{f.category}({f.severity.value})" for f in cr.findings]
            prov = Provenance(
                doc_id=doc_id,
                batch_id=b_id,
                source_uri=extracted.source_uri,
                uploader=actor,
                document_sha256=extracted.raw_sha256,
                chunk_sha256=cr.chunk.chunk_sha256,
                chunk_index=cr.chunk.chunk_index,
                char_start=cr.chunk.char_start,
                char_end=cr.chunk.char_end,
                parser_version=extracted.metadata.parser_version,
                scanner_version=scan_result.scanner_version,
                policy_version=evaluation.policy_version,
                embedding_model=self.embedder.model_name,
                findings_summary=summary,
            )
            chunk_records.append(
                ChunkRecord(
                    chunk_id=cr.chunk.chunk_id,
                    doc_id=doc_id,
                    batch_id=b_id,
                    collection=col,
                    chunk_index=cr.chunk.chunk_index,
                    char_start=cr.chunk.char_start,
                    char_end=cr.chunk.char_end,
                    text=cr.chunk.text,
                    chunk_sha256=cr.chunk.chunk_sha256,
                    source_uri=extracted.source_uri,
                    uploader=actor,
                    source_trust=source_trust,
                    content_risk=max(cr.content_risk, evaluation.content_risk if not cr.findings else cr.content_risk),
                    status=doc_status,
                    findings=cr.findings,
                    provenance=prov,
                )
            )

        self.metadata_store.save_document(doc_record, chunk_records)

        # Invariant: unscanned or non-ALLOW content is NEVER embedded or added to vector store.
        if evaluation.decision == Decision.ALLOW and not evaluation.blocked_from_embedding and chunk_records:
            embeddings = self.embedder.embed_texts([c.text for c in chunk_records])
            self.vector_store.upsert_chunks(chunk_records, embeddings)

        self.metadata_store.append_audit_event(
            AuditEvent(
                kind=AuditEventKind.UPLOAD,
                actor=actor,
                target_id=doc_id,
                message=(
                    f"{extracted.filename}: {evaluation.decision.value} "
                    f"(risk {evaluation.content_risk}, trust {source_trust}, batch {b_id})"
                ),
                details={
                    "batch_id": b_id,
                    "collection": col,
                    "decision": evaluation.decision.value,
                    "content_risk": evaluation.content_risk,
                    "source_trust": source_trust,
                    "policy_version": evaluation.policy_version,
                    "finding_count": len(all_findings),
                },
            )
        )
        return doc_record, scan_result

    def ingest_text(
        self,
        text: str,
        source_uri: str = "paste://manual",
        source_trust: int = 40,
        collection: str | None = None,
        uploader: str | None = None,
        batch_id: str | None = None,
    ) -> tuple[DocumentRecord, DocumentScanResult]:
        """Ingest direct text input through the exact same firewall pipeline."""
        return self.ingest_bytes(
            filename="direct_input.txt",
            raw_bytes=text.encode("utf-8"),
            source_uri=source_uri,
            source_trust=source_trust,
            collection=collection,
            uploader=uploader,
            batch_id=batch_id,
            explicit_format=InputFormat.TEXT,
        )

    def review_document(self, doc_id: str, req: ReviewActionRequest) -> DocumentRecord | None:
        """Apply a human override decision, syncing Chroma vectors and audit history."""
        new_status = ChunkStatus(req.decision.value)
        review_entry = {
            "reviewer": req.reviewer,
            "decision": req.decision.value,
            "reason": req.reason,
        }
        updated = self.metadata_store.update_document_decision(
            doc_id=doc_id,
            decision=req.decision,
            status=new_status,
            reason=req.reason,
            review_entry=review_entry,
        )
        if updated is None:
            return None

        doc_chunks = [c for c in self.metadata_store.list_chunks(limit=500) if c.doc_id == doc_id]
        if req.decision == Decision.ALLOW:
            if doc_chunks:
                embeddings = self.embedder.embed_texts([c.text for c in doc_chunks])
                self.vector_store.upsert_chunks(doc_chunks, embeddings)
        else:
            self.vector_store.delete_by_doc(doc_id)

        self.metadata_store.append_audit_event(
            AuditEvent(
                kind=AuditEventKind.OVERRIDE,
                actor=req.reviewer,
                target_id=doc_id,
                message=f"{updated.filename}: {req.decision.value} — {req.reason}",
                details={"decision": req.decision.value, "batch_id": updated.batch_id},
            )
        )
        return updated

    def rollback_batch(self, batch_id: str, actor: str = "local-operator") -> dict[str, int | str]:
        """Purge all vectors from a batch in Chroma and mark metadata rolled back."""
        removed_vectors = self.vector_store.delete_by_batch(batch_id)
        updated_chunks = self.metadata_store.mark_batch_rolled_back(batch_id)
        self.metadata_store.append_audit_event(
            AuditEvent(
                kind=AuditEventKind.ROLLBACK,
                actor=actor,
                target_id=batch_id,
                message=f"Batch {batch_id} rolled back: {removed_vectors} vector(s) purged.",
                details={
                    "removed_vectors": removed_vectors,
                    "updated_chunks": updated_chunks,
                },
            )
        )
        return {
            "batch_id": batch_id,
            "removed_vectors": removed_vectors,
            "updated_chunks": updated_chunks,
        }
