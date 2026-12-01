"""Alert orchestration service running anomaly checks and managing triage state."""

from __future__ import annotations

from memguard.interfaces import MetadataStore, VectorStoreAdapter
from memguard.models import (
    AlertRecord,
    AlertStatus,
    AuditEvent,
    AuditEventKind,
)
from memguard.monitoring.anomaly_detector import AnomalyDetector


class AlertService:
    """Runs explainable anomaly checks and persists investigation alerts."""

    def __init__(
        self,
        metadata_store: MetadataStore,
        vector_store: VectorStoreAdapter,
        detector: AnomalyDetector | None = None,
    ) -> None:
        self.metadata_store = metadata_store
        self.vector_store = vector_store
        self.detector = detector or AnomalyDetector()

    def run_checks(self, collection: str = "default", actor: str = "anomaly-monitor") -> list[AlertRecord]:
        policy = self.metadata_store.get_active_policy()
        embeddings = self.vector_store.get_embeddings_by_collection(collection)
        chunks = self.metadata_store.list_chunks(collection=collection, limit=500)
        events = self.metadata_store.list_retrieval_events(limit=100)

        found = self.detector.evaluate(
            collection=collection,
            embeddings_with_meta=embeddings,
            chunks=chunks,
            retrieval_events=events,
            policy=policy,
        )
        existing_open = {
            (a.kind, a.summary)
            for a in self.metadata_store.list_alerts(status=AlertStatus.OPEN, limit=100)
        }
        created: list[AlertRecord] = []
        for alert in found:
            if (alert.kind, alert.summary) in existing_open:
                continue
            self.metadata_store.save_alert(alert)
            self.metadata_store.append_audit_event(
                AuditEvent(
                    kind=AuditEventKind.ALERT,
                    actor=actor,
                    target_id=alert.alert_id,
                    message=f"[{alert.kind.value}] {alert.summary}",
                    details=alert.evidence,
                )
            )
            created.append(alert)
        return created

    def update_status(
        self, alert_id: str, status: AlertStatus, actor: str = "local-operator"
    ) -> AlertRecord | None:
        updated = self.metadata_store.update_alert_status(alert_id, status)
        if updated:
            self.metadata_store.append_audit_event(
                AuditEvent(
                    kind=AuditEventKind.ALERT,
                    actor=actor,
                    target_id=alert_id,
                    message=f"Alert {updated.kind.value} marked {status.value}",
                    details={"status": status.value},
                )
            )
        return updated
