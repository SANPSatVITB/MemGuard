"""Six explainable anomaly checks over vector distributions and retrieval telemetry."""

from __future__ import annotations

from collections import Counter

import numpy as np
from sklearn.cluster import KMeans
from sklearn.metrics.pairwise import cosine_similarity

from memguard.models import (
    AlertKind,
    AlertRecord,
    ChunkRecord,
    PolicyConfig,
    RetrievalEvent,
    Severity,
)


def _cosine_distance(a: np.ndarray, b: np.ndarray) -> float:
    denom = float(np.linalg.norm(a) * np.linalg.norm(b))
    if denom == 0.0:
        return 0.0
    sim = float(np.dot(a, b) / denom)
    return max(0.0, 1.0 - sim)


class AnomalyDetector:
    """Runs transparent, threshold-driven drift and behavioral checks."""

    def evaluate(
        self,
        collection: str,
        embeddings_with_meta: list[tuple[str, list[float], dict]],
        chunks: list[ChunkRecord],
        retrieval_events: list[RetrievalEvent],
        policy: PolicyConfig,
    ) -> list[AlertRecord]:
        alerts: list[AlertRecord] = []

        # Order embeddings oldest -> newest by chunk creation time and index.
        sorted_chunks = sorted(chunks, key=lambda c: (c.created_at, c.chunk_index))
        chunk_order = {c.chunk_id: idx for idx, c in enumerate(sorted_chunks)}
        ordered = sorted(embeddings_with_meta, key=lambda x: chunk_order.get(x[0], 0))

        if len(ordered) >= 6:
            split = max(3, len(ordered) // 2)
            base_vecs = np.asarray([e for _, e, _ in ordered[:split]], dtype=np.float32)
            recent_vecs = np.asarray([e for _, e, _ in ordered[split:]], dtype=np.float32)

            # 1. Embedding centroid drift
            base_centroid = base_vecs.mean(axis=0)
            recent_centroid = recent_vecs.mean(axis=0)
            dist = _cosine_distance(base_centroid, recent_centroid)
            if dist >= policy.drift_threshold:
                alerts.append(
                    AlertRecord(
                        kind=AlertKind.CENTROID_DRIFT,
                        severity=Severity.HIGH if dist >= policy.drift_threshold * 1.5 else Severity.MEDIUM,
                        summary=(
                            f"Collection '{collection}' centroid shifted by cosine distance {dist:.3f} "
                            f"(threshold {policy.drift_threshold:.3f})."
                        ),
                        evidence={
                            "collection": collection,
                            "cosine_distance": round(dist, 4),
                            "threshold": policy.drift_threshold,
                            "baseline_count": int(len(base_vecs)),
                            "recent_count": int(len(recent_vecs)),
                        },
                    )
                )

            # 2. Cluster-distribution shift
            unique_base = len(np.unique(np.round(base_vecs, 4), axis=0))
            if len(base_vecs) >= 4 and len(recent_vecs) >= 2 and unique_base >= 2:
                k = min(3, unique_base)
                kmeans = KMeans(n_clusters=k, n_init=5, random_state=42)
                base_labels = kmeans.fit_predict(base_vecs)
                recent_labels = kmeans.predict(recent_vecs)
                base_dist = np.bincount(base_labels, minlength=k) / len(base_labels)
                recent_dist = np.bincount(recent_labels, minlength=k) / len(recent_labels)
                tvd = float(0.5 * np.abs(base_dist - recent_dist).sum())
                if tvd >= 0.35:
                    alerts.append(
                        AlertRecord(
                            kind=AlertKind.CLUSTER_SHIFT,
                            severity=Severity.MEDIUM,
                            summary=(
                                f"Cluster-distribution total variation shift {tvd:.2f} in '{collection}' "
                                "(threshold 0.35)."
                            ),
                            evidence={
                                "collection": collection,
                                "tvd": round(tvd, 4),
                                "baseline_shares": [round(float(x), 3) for x in base_dist],
                                "recent_shares": [round(float(x), 3) for x in recent_dist],
                            },
                        )
                    )

        # 3. Near-duplicate ingestion burst
        if len(ordered) >= 3:
            recent_slice = ordered[-min(12, len(ordered)) :]
            mat = np.asarray([e for _, e, _ in recent_slice], dtype=np.float32)
            sims = cosine_similarity(mat)
            n = len(recent_slice)
            high_pairs = 0
            total_pairs = n * (n - 1) // 2
            for i in range(n):
                for j in range(i + 1, n):
                    if sims[i, j] >= policy.duplicate_similarity_threshold:
                        high_pairs += 1
            if high_pairs >= 3 and total_pairs > 0 and (high_pairs / total_pairs) >= 0.25:
                alerts.append(
                    AlertRecord(
                        kind=AlertKind.DUPLICATE_BURST,
                        severity=Severity.HIGH,
                        summary=(
                            f"Near-duplicate ingestion burst detected in '{collection}': "
                            f"{high_pairs} chunk pairs exceed {policy.duplicate_similarity_threshold:.2f} similarity."
                        ),
                        evidence={
                            "collection": collection,
                            "high_similarity_pairs": high_pairs,
                            "total_pairs": total_pairs,
                            "threshold": policy.duplicate_similarity_threshold,
                        },
                    )
                )

        # Retrieval telemetry checks (4, 5, 6)
        col_events = [ev for ev in retrieval_events if ev.collection == collection]
        if col_events:
            # 4. New-document retrieval dominance
            chunk_to_doc = {c.chunk_id: c.doc_id for c in chunks}
            all_returned = [cid for ev in col_events[:25] for cid in ev.returned_chunk_ids]
            if len(all_returned) >= 4:
                doc_counts = Counter(chunk_to_doc.get(cid, cid) for cid in all_returned)
                top_doc, top_count = doc_counts.most_common(1)[0]
                share = top_count / len(all_returned)
                total_docs = len({c.doc_id for c in chunks})
                if share >= policy.dominance_share_threshold and total_docs >= 2:
                    alerts.append(
                        AlertRecord(
                            kind=AlertKind.RETRIEVAL_DOMINANCE,
                            severity=Severity.MEDIUM,
                            summary=(
                                f"Document {top_doc} dominates {share:.0%} of recent top results "
                                f"(threshold {policy.dominance_share_threshold:.0%})."
                            ),
                            evidence={
                                "doc_id": top_doc,
                                "hits": top_count,
                                "total_hits": len(all_returned),
                                "share": round(share, 3),
                            },
                        )
                    )

            # 5. Excessive low-trust retrieval
            total_hits = sum(ev.total_hit_count for ev in col_events[:25])
            low_hits = sum(ev.low_trust_hit_count for ev in col_events[:25])
            if total_hits >= 3:
                low_ratio = low_hits / total_hits
                if low_ratio >= policy.low_trust_ratio_threshold:
                    alerts.append(
                        AlertRecord(
                            kind=AlertKind.LOW_TRUST_EXCESS,
                            severity=Severity.MEDIUM,
                            summary=(
                                f"Low-trust memories accounted for {low_ratio:.0%} of recent retrievals "
                                f"(threshold {policy.low_trust_ratio_threshold:.0%})."
                            ),
                            evidence={
                                "low_trust_hits": low_hits,
                                "total_hits": total_hits,
                                "ratio": round(low_ratio, 3),
                            },
                        )
                    )

            # 6. Repeated quarantined-content access probes
            blocked_total = sum(len(ev.blocked_chunk_ids) for ev in col_events[:25])
            if blocked_total >= policy.probe_alert_count:
                alerts.append(
                    AlertRecord(
                        kind=AlertKind.QUARANTINE_PROBE,
                        severity=Severity.HIGH,
                        summary=(
                            f"Detected {blocked_total} blocked/quarantined retrieval probe(s) "
                            f"(threshold {policy.probe_alert_count})."
                        ),
                        evidence={
                            "blocked_probes": blocked_total,
                            "threshold": policy.probe_alert_count,
                        },
                    )
                )

        return alerts
