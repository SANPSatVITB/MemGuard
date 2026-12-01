"""Application container wiring services and adapters via interfaces."""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Request

from memguard.config import Settings
from memguard.detection.engine import ExplainableDetector
from memguard.embeddings.local_embedder import (
    DeterministicHashEmbedder,
    SentenceTransformerEmbedder,
)
from memguard.interfaces import Embedder
from memguard.monitoring.anomaly_detector import AnomalyDetector
from memguard.policy.engine import FirewallPolicyEngine
from memguard.services.alert_service import AlertService
from memguard.services.ingestion_service import IngestionService
from memguard.services.retrieval_gateway import RetrievalGateway
from memguard.storage.chroma_store import ChromaVectorStore
from memguard.storage.sqlite_store import SQLiteMetadataStore


@dataclass
class AppContainer:
    settings: Settings
    metadata_store: SQLiteMetadataStore
    vector_store: ChromaVectorStore
    embedder: Embedder
    ingestion_service: IngestionService
    retrieval_gateway: RetrievalGateway
    alert_service: AlertService


def build_container(settings: Settings | None = None) -> AppContainer:
    """Instantiate all Phase 1 adapters and services."""
    cfg = settings or Settings()
    cfg.ensure_dirs()
    meta = SQLiteMetadataStore(cfg.sqlite_path)
    vec = ChromaVectorStore(cfg.chroma_dir)
    embedder: Embedder = (
        DeterministicHashEmbedder()
        if cfg.use_mock_embedder
        else SentenceTransformerEmbedder(cfg.embedding_model)
    )
    detector = ExplainableDetector()
    policy_engine = FirewallPolicyEngine()
    ingestion = IngestionService(
        settings=cfg,
        metadata_store=meta,
        vector_store=vec,
        detector=detector,
        policy_engine=policy_engine,
        embedder=embedder,
    )
    gateway = RetrievalGateway(metadata_store=meta, vector_store=vec, embedder=embedder)
    alerts = AlertService(
        metadata_store=meta,
        vector_store=vec,
        detector=AnomalyDetector(),
    )
    return AppContainer(
        settings=cfg,
        metadata_store=meta,
        vector_store=vec,
        embedder=embedder,
        ingestion_service=ingestion,
        retrieval_gateway=gateway,
        alert_service=alerts,
    )


def get_container(request: Request) -> AppContainer:
    """FastAPI dependency returning the wired AppContainer."""
    return request.app.state.container
