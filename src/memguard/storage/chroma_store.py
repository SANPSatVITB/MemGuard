"""Chroma persistent vector store adapter implementing VectorStoreAdapter."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import chromadb

from memguard.models import ChunkRecord, ChunkStatus


class ChromaVectorStore:
    """Local persistent Chroma adapter storing only approved memory vectors."""

    COLLECTION_NAME = "memguard_memories"

    def __init__(self, persist_dir: Path) -> None:
        self.persist_dir = Path(persist_dir)
        self.persist_dir.mkdir(parents=True, exist_ok=True)
        self._client = chromadb.PersistentClient(path=str(self.persist_dir))
        self._col = self._client.get_or_create_collection(
            name=self.COLLECTION_NAME,
            metadata={"hnsw:space": "cosine"},
        )

    def upsert_chunks(
        self,
        chunks: list[ChunkRecord],
        embeddings: list[list[float]],
    ) -> None:
        if not chunks:
            return
        if len(chunks) != len(embeddings):
            raise ValueError("chunks and embeddings length mismatch")
        for c in chunks:
            if c.status != ChunkStatus.ALLOW:
                raise ValueError(
                    f"Refusing to store non-ALLOW chunk {c.chunk_id} (status={c.status.value})"
                )

        ids = [c.chunk_id for c in chunks]
        documents = [c.text for c in chunks]
        metadatas = [
            {
                "doc_id": c.doc_id,
                "batch_id": c.batch_id,
                "collection": c.collection,
                "source_uri": c.source_uri,
                "uploader": c.uploader,
                "source_trust": int(c.source_trust),
                "content_risk": int(c.content_risk),
                "document_sha256": c.provenance.document_sha256,
                "chunk_sha256": c.chunk_sha256,
                "chunk_index": int(c.chunk_index),
                "char_start": int(c.char_start),
                "char_end": int(c.char_end),
                "parser_version": c.provenance.parser_version,
                "scanner_version": c.provenance.scanner_version,
                "policy_version": int(c.provenance.policy_version),
                "embedding_model": c.provenance.embedding_model,
                "status": c.status.value,
            }
            for c in chunks
        ]
        self._col.upsert(ids=ids, embeddings=embeddings, documents=documents, metadatas=metadatas)

    def query(
        self,
        query_embedding: list[float],
        collection: str,
        top_k: int,
        where: dict[str, Any] | None = None,
    ) -> list[tuple[str, float, dict[str, Any]]]:
        count = self._col.count()
        if count == 0:
            return []
        filters: list[dict[str, Any]] = [
            {"collection": collection},
            {"status": ChunkStatus.ALLOW.value},
        ]
        if where:
            for k, v in where.items():
                filters.append({k: v})
        where_clause: dict[str, Any] = {"$and": filters} if len(filters) > 1 else filters[0]
        res = self._col.query(
            query_embeddings=[query_embedding],
            n_results=min(top_k, count),
            where=where_clause,
            include=["metadatas", "distances"],
        )
        ids = (res.get("ids") or [[]])[0]
        dists = (res.get("distances") or [[]])[0]
        metas = (res.get("metadatas") or [[]])[0]
        out: list[tuple[str, float, dict[str, Any]]] = []
        for cid, dist, meta in zip(ids, dists, metas):
            similarity = max(0.0, 1.0 - float(dist))
            out.append((cid, similarity, dict(meta or {})))
        return out

    def delete_by_batch(self, batch_id: str) -> int:
        existing = self._col.get(where={"batch_id": batch_id}, include=[])
        ids = existing.get("ids") or []
        if ids:
            self._col.delete(ids=ids)
        return len(ids)

    def delete_by_doc(self, doc_id: str) -> int:
        existing = self._col.get(where={"doc_id": doc_id}, include=[])
        ids = existing.get("ids") or []
        if ids:
            self._col.delete(ids=ids)
        return len(ids)

    def get_embeddings_by_collection(
        self, collection: str
    ) -> list[tuple[str, list[float], dict[str, Any]]]:
        if self._col.count() == 0:
            return []
        res = self._col.get(
            where={"$and": [{"collection": collection}, {"status": ChunkStatus.ALLOW.value}]},
            include=["embeddings", "metadatas"],
        )
        ids = res.get("ids") or []
        embs = res.get("embeddings")
        if embs is None:
            embs = []
        metas = res.get("metadatas") or []
        out: list[tuple[str, list[float], dict[str, Any]]] = []
        for cid, emb, meta in zip(ids, embs, metas):
            out.append((cid, [float(x) for x in emb], dict(meta or {})))
        return out
