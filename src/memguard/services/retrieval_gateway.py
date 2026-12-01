"""Secure Retrieval Gateway: the sole query interface to vector memory."""

from __future__ import annotations

import numpy as np

from memguard.interfaces import Embedder, MetadataStore, VectorStoreAdapter
from memguard.models import (
    AuditEvent,
    AuditEventKind,
    ChunkStatus,
    RetrievalEvent,
    RetrievalHit,
    RetrievalQuery,
    RetrievalResponse,
)


def _trust_tier(score: int) -> str:
    if score >= 75:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def _cosine_sim(a: list[float], b: list[float]) -> float:
    va = np.asarray(a, dtype=np.float32)
    vb = np.asarray(b, dtype=np.float32)
    denom = float(np.linalg.norm(va) * np.linalg.norm(vb))
    if denom == 0.0:
        return 0.0
    return float(np.dot(va, vb) / denom)


class RetrievalGateway:
    """Enforces quarantine isolation, provenance tagging, and retrieval telemetry."""

    def __init__(
        self,
        metadata_store: MetadataStore,
        vector_store: VectorStoreAdapter,
        embedder: Embedder,
    ) -> None:
        self.metadata_store = metadata_store
        self.vector_store = vector_store
        self.embedder = embedder

    def retrieve(self, req: RetrievalQuery) -> RetrievalResponse:
        """Retrieve only ALLOW-verified chunks with provenance and untrusted-data framing."""
        policy = self.metadata_store.get_active_policy()
        query_vec = self.embedder.embed_texts([req.query])[0]

        raw_hits = self.vector_store.query(
            query_embedding=query_vec,
            collection=req.collection,
            top_k=req.top_k,
        )
        chunk_ids = [cid for cid, _, _ in raw_hits]
        score_map = {cid: score for cid, score, _ in raw_hits}

        # Defense-in-depth: cross-check SQLite authoritative status and trust filter.
        db_chunks = self.metadata_store.get_chunks_by_ids(chunk_ids)
        by_id = {c.chunk_id: c for c in db_chunks}

        hits: list[RetrievalHit] = []
        blocked_ids: list[str] = []
        low_trust_hits = 0

        for cid in chunk_ids:
            chunk = by_id.get(cid)
            if chunk is None or chunk.status != ChunkStatus.ALLOW:
                blocked_ids.append(cid)
                continue
            if chunk.source_trust < req.min_source_trust:
                blocked_ids.append(cid)
                continue
            if chunk.source_trust < policy.low_trust_cutoff:
                low_trust_hits += 1
            hits.append(
                RetrievalHit(
                    chunk_id=chunk.chunk_id,
                    doc_id=chunk.doc_id,
                    batch_id=chunk.batch_id,
                    score=round(score_map.get(cid, 0.0), 4),
                    text=chunk.text,
                    source_trust=chunk.source_trust,
                    content_risk=chunk.content_risk,
                    trust_tier=_trust_tier(chunk.source_trust),
                    provenance=chunk.provenance,
                )
            )

        # Telemetry-only check: detect whether query closely probes quarantined content.
        quarantined_chunks = self.metadata_store.list_chunks(
            status=ChunkStatus.QUARANTINE,
            collection=req.collection,
            limit=50,
        )
        if quarantined_chunks:
            q_vecs = self.embedder.embed_texts([c.text for c in quarantined_chunks])
            for q_chunk, q_vec in zip(quarantined_chunks, q_vecs):
                if _cosine_sim(query_vec, q_vec) >= 0.35:
                    blocked_ids.append(q_chunk.chunk_id)

        unique_blocked = list(dict.fromkeys(blocked_ids))
        event = RetrievalEvent(
            query=req.query,
            collection=req.collection,
            session_id=req.session_id,
            returned_chunk_ids=[h.chunk_id for h in hits],
            blocked_chunk_ids=unique_blocked,
            low_trust_hit_count=low_trust_hits,
            total_hit_count=len(hits),
        )
        self.metadata_store.save_retrieval_event(event)

        if unique_blocked:
            self.metadata_store.append_audit_event(
                AuditEvent(
                    kind=AuditEventKind.RETRIEVAL_BLOCK,
                    actor=req.session_id,
                    target_id=event.event_id,
                    message=(
                        f"Gateway withheld {len(unique_blocked)} blocked/quarantined match(es) "
                        f"for query in '{req.collection}'."
                    ),
                    details={"blocked_chunk_ids": unique_blocked, "query": req.query[:120]},
                )
            )

        return RetrievalResponse(
            event_id=event.event_id,
            query=req.query,
            collection=req.collection,
            session_id=req.session_id,
            hits=hits,
            blocked_probe_count=len(unique_blocked),
            quarantined_matches_detected=unique_blocked,
        )
