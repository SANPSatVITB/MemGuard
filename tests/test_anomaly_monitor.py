"""Tests for all six explainable anomaly detector checks."""

from datetime import datetime, timedelta, timezone

import numpy as np

from memguard.models import (
    AlertKind,
    ChunkRecord,
    ChunkStatus,
    PolicyConfig,
    Provenance,
    RetrievalEvent,
)
from memguard.monitoring.anomaly_detector import AnomalyDetector


def _chunk(cid: str, doc_id: str, offset_min: int) -> ChunkRecord:
    ts = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=offset_min)
    return ChunkRecord(
        chunk_id=cid,
        doc_id=doc_id,
        batch_id="B_1",
        collection="default",
        chunk_index=0,
        char_start=0,
        char_end=20,
        text="sample text",
        chunk_sha256="h",
        source_uri="test://src",
        uploader="tester",
        source_trust=20,
        content_risk=5,
        status=ChunkStatus.ALLOW,
        created_at=ts,
        provenance=Provenance(
            doc_id=doc_id,
            batch_id="B_1",
            source_uri="test://src",
            uploader="tester",
            document_sha256="hd",
            chunk_sha256="h",
            chunk_index=0,
            char_start=0,
            char_end=20,
            parser_version="p1",
            scanner_version="s1",
            policy_version=1,
            embedding_model="mock",
        ),
    )


def test_anomaly_detector_flags_drift_cluster_burst_dominance_trust_and_probes() -> None:
    rng = np.random.default_rng(7)
    base_a = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)
    base_b = np.array([0.0, 0.0, 1.0, 0.0], dtype=np.float32)
    drift_vec = np.array([0.0, 1.0, 0.0, 0.0], dtype=np.float32)

    embeddings: list[tuple[str, list[float], dict]] = []
    chunks: list[ChunkRecord] = []

    # 4 baseline chunks across 2 clusters
    for i in range(4):
        cid = f"c_base_{i}"
        anchor = base_a if i < 2 else base_b
        v = anchor + rng.normal(0, 0.03, size=4).astype(np.float32)
        v = (v / np.linalg.norm(v)).tolist()
        embeddings.append((cid, v, {}))
        chunks.append(_chunk(cid, f"doc_base_{i}", offset_min=i))

    # 4 recent near-duplicate drifted chunks in direction [0, 1, ...]
    for i in range(4):
        cid = f"c_drift_{i}"
        v = drift_vec.tolist()
        embeddings.append((cid, v, {}))
        chunks.append(_chunk(cid, "doc_poison", offset_min=10 + i))

    events = [
        RetrievalEvent(
            query=f"q{i}",
            collection="default",
            session_id="s-1",
            returned_chunk_ids=["c_drift_0"],
            blocked_chunk_ids=["q_bad_1"],
            low_trust_hit_count=1,
            total_hit_count=1,
        )
        for i in range(5)
    ]

    policy = PolicyConfig(
        drift_threshold=0.22,
        duplicate_similarity_threshold=0.92,
        dominance_share_threshold=0.35,
        low_trust_ratio_threshold=0.5,
        probe_alert_count=3,
    )
    alerts = AnomalyDetector().evaluate("default", embeddings, chunks, events, policy)
    kinds = {a.kind for a in alerts}
    assert AlertKind.CENTROID_DRIFT in kinds
    assert AlertKind.CLUSTER_SHIFT in kinds
    assert AlertKind.DUPLICATE_BURST in kinds
    assert AlertKind.RETRIEVAL_DOMINANCE in kinds
    assert AlertKind.LOW_TRUST_EXCESS in kinds
    assert AlertKind.QUARANTINE_PROBE in kinds
