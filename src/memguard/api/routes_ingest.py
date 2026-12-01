"""Ingestion, upload, and batch rollback endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field

from memguard.api.deps import AppContainer, get_container
from memguard.ingestion.validator import IngestionValidationError

router = APIRouter(prefix="/api/v1", tags=["ingestion"])


class TextIngestRequest(BaseModel):
    text: str = Field(min_length=1)
    source_uri: str = "paste://manual"
    source_trust: int = Field(default=40, ge=0, le=100)
    collection: str = "default"
    uploader: str = "local-operator"
    batch_id: str | None = None


def _serialize_ingest_response(doc, scan) -> dict:
    return {
        "document": doc.model_dump(mode="json"),
        "findings": [f.model_dump(mode="json") for f in doc.findings],
        "chunk_count": len(scan.chunk_results),
        "chunks": [
            {
                "chunk_id": cr.chunk.chunk_id,
                "chunk_index": cr.chunk.chunk_index,
                "char_start": cr.chunk.char_start,
                "char_end": cr.chunk.char_end,
                "content_risk": cr.content_risk,
                "max_severity": cr.max_severity.value,
                "findings": [f.model_dump(mode="json") for f in cr.findings],
            }
            for cr in scan.chunk_results
        ],
    }


@router.post("/ingest/text")
def ingest_text(
    payload: TextIngestRequest,
    container: AppContainer = Depends(get_container),
) -> dict:
    try:
        doc, scan = container.ingestion_service.ingest_text(
            text=payload.text,
            source_uri=payload.source_uri,
            source_trust=payload.source_trust,
            collection=payload.collection,
            uploader=payload.uploader,
            batch_id=payload.batch_id,
        )
        return _serialize_ingest_response(doc, scan)
    except IngestionValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/ingest/file")
async def ingest_file(
    file: UploadFile = File(...),
    source_trust: int = Form(40),
    collection: str = Form("default"),
    source_uri: str | None = Form(None),
    uploader: str = Form("local-operator"),
    batch_id: str | None = Form(None),
    container: AppContainer = Depends(get_container),
) -> dict:
    raw = await file.read()
    try:
        doc, scan = container.ingestion_service.ingest_bytes(
            filename=file.filename or "upload.txt",
            raw_bytes=raw,
            source_uri=source_uri or f"upload://{file.filename or 'upload.txt'}",
            source_trust=max(0, min(100, source_trust)),
            collection=collection,
            uploader=uploader,
            batch_id=batch_id,
        )
        return _serialize_ingest_response(doc, scan)
    except IngestionValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/batches")
def list_batches(container: AppContainer = Depends(get_container)) -> list[dict]:
    return [b.model_dump(mode="json") for b in container.metadata_store.list_batches(limit=100)]


@router.post("/batches/{batch_id}/rollback")
def rollback_batch(
    batch_id: str,
    actor: str = "local-operator",
    container: AppContainer = Depends(get_container),
) -> dict:
    return container.ingestion_service.rollback_batch(batch_id=batch_id, actor=actor)
