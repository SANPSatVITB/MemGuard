"""Swappable port/adapter interfaces enabling Phase 2 expansion without core changes."""

from __future__ import annotations

from typing import Any, Protocol

from memguard.models import (
    AlertRecord,
    AlertStatus,
    AuditEvent,
    ChunkCandidate,
    ChunkRecord,
    ChunkStatus,
    Decision,
    DocumentRecord,
    DocumentScanResult,
    ExtractedDocument,
    IngestionBatch,
    PolicyConfig,
    PolicyEvaluation,
    RetrievalEvent,
)


class Detector(Protocol):
    """Scans extracted text and chunks for latent adversarial instructions."""

    version: str

    def scan_document(
        self,
        doc_id: str,
        extracted: ExtractedDocument,
        chunks: list[ChunkCandidate],
    ) -> DocumentScanResult:
        """Return explainable findings and max-severity risk summary."""
        ...


class PolicyEngine(Protocol):
    """Evaluates scan results + source trust against versioned policy."""

    def evaluate(
        self,
        scan_result: DocumentScanResult,
        source_trust: int,
        policy: PolicyConfig,
    ) -> PolicyEvaluation:
        """Produce a deterministic ALLOW/REVIEW/QUARANTINE/REJECT evaluation."""
        ...


class Embedder(Protocol):
    """Generates dense vector embeddings for text chunks."""

    model_name: str

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        """Embed one or more strings into normalized float vectors."""
        ...


class VectorStoreAdapter(Protocol):
    """Abstraction over Chroma (Phase 1) and Qdrant/pgvector (Phase 2)."""

    def upsert_chunks(
        self,
        chunks: list[ChunkRecord],
        embeddings: list[list[float]],
    ) -> None:
        """Store approved chunks and metadata vectors."""
        ...

    def query(
        self,
        query_embedding: list[float],
        collection: str,
        top_k: int,
        where: dict[str, Any] | None = None,
    ) -> list[tuple[str, float, dict[str, Any]]]:
        """Return (chunk_id, similarity_score, metadata) hits."""
        ...

    def delete_by_batch(self, batch_id: str) -> int:
        """Remove all vectors belonging to a batch."""
        ...

    def delete_by_doc(self, doc_id: str) -> int:
        """Remove all vectors belonging to a document."""
        ...

    def get_embeddings_by_collection(self, collection: str) -> list[tuple[str, list[float], dict[str, Any]]]:
        """Return stored (chunk_id, vector, metadata) rows for drift/cluster analysis."""
        ...


class MetadataStore(Protocol):
    """Abstraction over SQLite (Phase 1) and PostgreSQL (Phase 2)."""

    def create_batch(self, batch: IngestionBatch) -> None: ...

    def save_document(self, document: DocumentRecord, chunks: list[ChunkRecord]) -> None: ...

    def get_document(self, doc_id: str) -> DocumentRecord | None: ...

    def list_documents(
        self,
        status: ChunkStatus | None = None,
        collection: str | None = None,
        limit: int = 100,
    ) -> list[DocumentRecord]: ...

    def list_chunks(
        self,
        status: ChunkStatus | None = None,
        collection: str | None = None,
        batch_id: str | None = None,
        limit: int = 200,
    ) -> list[ChunkRecord]: ...

    def get_chunks_by_ids(self, chunk_ids: list[str]) -> list[ChunkRecord]: ...

    def update_document_decision(
        self,
        doc_id: str,
        decision: Decision,
        status: ChunkStatus,
        reason: str,
        review_entry: dict[str, Any],
    ) -> DocumentRecord | None: ...

    def mark_batch_rolled_back(self, batch_id: str) -> int: ...

    def list_batches(self, limit: int = 100) -> list[IngestionBatch]: ...

    def save_retrieval_event(self, event: RetrievalEvent) -> None: ...

    def list_retrieval_events(self, limit: int = 100) -> list[RetrievalEvent]: ...

    def save_alert(self, alert: AlertRecord) -> None: ...

    def list_alerts(self, status: AlertStatus | None = None, limit: int = 100) -> list[AlertRecord]: ...

    def update_alert_status(self, alert_id: str, status: AlertStatus) -> AlertRecord | None: ...

    def get_active_policy(self) -> PolicyConfig: ...

    def save_policy(self, policy: PolicyConfig) -> PolicyConfig: ...

    def list_policies(self) -> list[PolicyConfig]: ...

    def append_audit_event(self, event: AuditEvent) -> None: ...

    def list_audit_events(self, kind: str | None = None, limit: int = 200) -> list[AuditEvent]: ...
