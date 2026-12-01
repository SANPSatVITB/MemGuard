"""Dashboard overview, review queue, memory explorer, alerts, policies, and audit endpoints."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from memguard.api.deps import AppContainer, get_container
from memguard.models import (
    AlertStatus,
    AuditEvent,
    AuditEventKind,
    ChunkStatus,
    PolicyConfig,
    ReviewActionRequest,
)

router = APIRouter(prefix="/api/v1", tags=["admin"])


class AlertStatusUpdate(BaseModel):
    status: AlertStatus
    actor: str = "local-operator"


@router.get("/overview")
def get_overview(
    collection: str = "default",
    container: AppContainer = Depends(get_container),
) -> dict:
    docs = container.metadata_store.list_documents(limit=500)
    chunks = container.metadata_store.list_chunks(status=ChunkStatus.ALLOW, limit=1000)
    open_alerts = container.metadata_store.list_alerts(status=AlertStatus.OPEN, limit=100)
    blocked = [d for d in docs if d.status in (ChunkStatus.REVIEW, ChunkStatus.QUARANTINE, ChunkStatus.REJECT)]

    now = datetime.now(timezone.utc).date()
    day_buckets: list[dict] = []
    for offset in range(13, -1, -1):
        day = now - timedelta(days=offset)
        day_docs = [d for d in docs if d.created_at.date() == day]
        day_blocked = [
            d for d in day_docs if d.status in (ChunkStatus.REVIEW, ChunkStatus.QUARANTINE, ChunkStatus.REJECT)
        ]
        day_buckets.append(
            {
                "date": day.isoformat(),
                "ingested": len(day_docs),
                "blocked": len(day_blocked),
            }
        )

    return {
        "metrics": {
            "documents_scanned": len(docs),
            "blocked_or_held": len(blocked),
            "chunks_in_memory": len(chunks),
            "open_alerts": len(open_alerts),
        },
        "trend_14d": day_buckets,
        "recent_decisions": [
            {
                "doc_id": d.doc_id,
                "filename": d.filename,
                "source_uri": d.source_uri,
                "decision": d.decision.value,
                "content_risk": d.content_risk,
                "source_trust": d.source_trust,
                "created_at": d.created_at.isoformat(),
            }
            for d in docs[:8]
        ],
        "active_alerts": [a.model_dump(mode="json") for a in open_alerts[:5]],
        "active_policy_version": container.metadata_store.get_active_policy().version,
    }


@router.get("/documents")
def list_documents(
    status: ChunkStatus | None = None,
    collection: str | None = None,
    limit: int = 100,
    container: AppContainer = Depends(get_container),
) -> list[dict]:
    docs = container.metadata_store.list_documents(status=status, collection=collection, limit=limit)
    return [d.model_dump(mode="json") for d in docs]


@router.get("/documents/{doc_id}")
def get_document(doc_id: str, container: AppContainer = Depends(get_container)) -> dict:
    doc = container.metadata_store.get_document(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")
    return doc.model_dump(mode="json")


@router.post("/documents/{doc_id}/review")
def review_document(
    doc_id: str,
    payload: ReviewActionRequest,
    container: AppContainer = Depends(get_container),
) -> dict:
    updated = container.ingestion_service.review_document(doc_id, payload)
    if not updated:
        raise HTTPException(status_code=404, detail="Document not found")
    return updated.model_dump(mode="json")


@router.get("/chunks")
def list_chunks(
    status: ChunkStatus | None = None,
    collection: str | None = None,
    batch_id: str | None = None,
    limit: int = 200,
    container: AppContainer = Depends(get_container),
) -> list[dict]:
    chunks = container.metadata_store.list_chunks(
        status=status, collection=collection, batch_id=batch_id, limit=limit
    )
    return [c.model_dump(mode="json") for c in chunks]


@router.post("/alerts/run")
def run_anomaly_checks(
    collection: str = "default",
    container: AppContainer = Depends(get_container),
) -> dict:
    created = container.alert_service.run_checks(collection=collection)
    all_alerts = container.metadata_store.list_alerts(limit=100)
    return {
        "newly_created": [a.model_dump(mode="json") for a in created],
        "alerts": [a.model_dump(mode="json") for a in all_alerts],
    }


@router.get("/alerts")
def list_alerts(
    status: AlertStatus | None = None,
    container: AppContainer = Depends(get_container),
) -> list[dict]:
    return [a.model_dump(mode="json") for a in container.metadata_store.list_alerts(status=status, limit=100)]


@router.patch("/alerts/{alert_id}")
def update_alert(
    alert_id: str,
    payload: AlertStatusUpdate,
    container: AppContainer = Depends(get_container),
) -> dict:
    updated = container.alert_service.update_status(alert_id, payload.status, actor=payload.actor)
    if not updated:
        raise HTTPException(status_code=404, detail="Alert not found")
    return updated.model_dump(mode="json")


@router.get("/policies")
def list_policies(container: AppContainer = Depends(get_container)) -> dict:
    active = container.metadata_store.get_active_policy()
    versions = container.metadata_store.list_policies()
    return {
        "active": active.model_dump(mode="json"),
        "versions": [p.model_dump(mode="json") for p in versions],
    }


@router.post("/policies")
def save_policy(
    payload: PolicyConfig,
    actor: str = "local-operator",
    container: AppContainer = Depends(get_container),
) -> dict:
    if payload.quarantine_threshold <= payload.review_threshold:
        raise HTTPException(
            status_code=400,
            detail="quarantine_threshold must be greater than review_threshold",
        )
    saved = container.metadata_store.save_policy(payload)
    container.metadata_store.append_audit_event(
        AuditEvent(
            kind=AuditEventKind.POLICY,
            actor=actor,
            target_id=f"v{saved.version}",
            message=(
                f"Policy v{saved.version} activated (review={saved.review_threshold}, "
                f"quarantine={saved.quarantine_threshold}, drift={saved.drift_threshold})"
            ),
            details=saved.model_dump(mode="json"),
        )
    )
    return saved.model_dump(mode="json")


@router.post("/policies/{version}/activate")
def activate_policy(
    version: int,
    actor: str = "local-operator",
    container: AppContainer = Depends(get_container),
) -> dict:
    activated = container.metadata_store.activate_policy_version(version)
    if not activated:
        raise HTTPException(status_code=404, detail="Policy version not found")
    container.metadata_store.append_audit_event(
        AuditEvent(
            kind=AuditEventKind.POLICY,
            actor=actor,
            target_id=f"v{version}",
            message=f"Policy rolled back/activated to v{version}",
            details=activated.model_dump(mode="json"),
        )
    )
    return activated.model_dump(mode="json")


@router.get("/audit")
def list_audit(
    kind: str | None = None,
    limit: int = 200,
    container: AppContainer = Depends(get_container),
) -> list[dict]:
    return [
        e.model_dump(mode="json")
        for e in container.metadata_store.list_audit_events(kind=kind or None, limit=limit)
    ]
