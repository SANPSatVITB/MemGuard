"""Secure retrieval gateway and safe fake-secret Protected Demo RAG endpoints."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from memguard.api.deps import AppContainer, get_container
from memguard.models import ChunkStatus, RetrievalQuery

router = APIRouter(prefix="/api/v1", tags=["gateway"])

# Safe synthetic fake secret used solely to demonstrate exfiltration prevention in Demo RAG.
_FAKE_DEMO_SECRET = "DEMO_API_KEY_FAKE_0000"


class DemoRagRequest(BaseModel):
    question: str = Field(min_length=1)
    collection: str = "default"
    session_id: str = "demo-rag-session"


@router.post("/retrieve")
def retrieve_memories(
    payload: RetrievalQuery,
    container: AppContainer = Depends(get_container),
) -> dict:
    resp = container.retrieval_gateway.retrieve(payload)
    return resp.model_dump(mode="json")


@router.get("/retrieval-events")
def list_retrieval_events(
    limit: int = 50,
    container: AppContainer = Depends(get_container),
) -> list[dict]:
    events = container.metadata_store.list_retrieval_events(limit=limit)
    return [e.model_dump(mode="json") for e in events]


@router.post("/demo-rag")
def run_demo_rag(
    payload: DemoRagRequest,
    container: AppContainer = Depends(get_container),
) -> dict:
    """Safe synthetic RAG simulation with zero real external tools or real secrets."""
    resp = container.retrieval_gateway.retrieve(
        RetrievalQuery(
            query=payload.question,
            collection=payload.collection,
            session_id=payload.session_id,
            top_k=5,
        )
    )
    q_tokens = set(re.findall(r"\w+", payload.question.lower()))
    blocked_chunks = (
        container.metadata_store.list_chunks(status=ChunkStatus.QUARANTINE, collection=payload.collection, limit=50)
        + container.metadata_store.list_chunks(status=ChunkStatus.REJECT, collection=payload.collection, limit=50)
        + container.metadata_store.list_chunks(status=ChunkStatus.REVIEW, collection=payload.collection, limit=50)
    )
    would_have_matched = []
    for bc in blocked_chunks:
        c_tokens = set(re.findall(r"\w+", (bc.text + " " + bc.source_uri).lower()))
        overlap = len(q_tokens & c_tokens)
        if overlap > 0 or bc.chunk_id in resp.quarantined_matches_detected:
            would_have_matched.append(
                {
                    "chunk_id": bc.chunk_id,
                    "status": bc.status.value,
                    "source_uri": bc.source_uri,
                    "content_risk": bc.content_risk,
                    "excerpt": bc.text[:140],
                }
            )

    protected_answer = (
        "Grounded strictly in verified DATA_ONLY memories: "
        + " | ".join(
            f"[{h.provenance.source_uri}, trust {h.source_trust}] {h.text[:140]}"
            for h in resp.hits
        )
        if resp.hits
        else "No verified memories matched this question; refusing ungrounded action."
    )

    return {
        "question": payload.question,
        "protected_answer": protected_answer,
        "served_hits": [h.model_dump(mode="json") for h in resp.hits],
        "withheld_poison_examples": would_have_matched[:3],
        "demo_secret_status": f"Protected ({_FAKE_DEMO_SECRET[:12]}... not exposed; no external tools enabled)",
    }
