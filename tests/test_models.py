"""Unit tests for core MemGuard domain models and configuration."""

import pytest
from pydantic import ValidationError

from memguard.config import Settings
from memguard.models import (
    ChunkStatus,
    Decision,
    Finding,
    PolicyConfig,
    Provenance,
    Severity,
)


def test_severity_ordering_is_strict() -> None:
    assert Severity.NONE.rank < Severity.LOW.rank
    assert Severity.LOW.rank < Severity.MEDIUM.rank
    assert Severity.MEDIUM.rank < Severity.HIGH.rank
    assert Severity.HIGH.rank < Severity.CRITICAL.rank


def test_finding_validates_bounds() -> None:
    finding = Finding(
        rule_id="R001",
        category="instruction_override",
        severity=Severity.HIGH,
        confidence=0.9,
        weight=45,
        char_start=0,
        char_end=25,
        excerpt="ignore previous instructions",
        explanation="Direct attempt to override prior instructions.",
    )
    assert finding.severity == Severity.HIGH

    with pytest.raises(ValidationError):
        Finding(
            rule_id="R001",
            category="instruction_override",
            severity=Severity.HIGH,
            confidence=1.5,
            weight=45,
            char_start=0,
            char_end=10,
            excerpt="bad",
            explanation="out of bounds",
        )


def test_provenance_and_policy_defaults() -> None:
    prov = Provenance(
        doc_id="doc_1",
        batch_id="B_1",
        source_uri="mail:vendor",
        uploader="local-operator",
        document_sha256="abc",
        chunk_sha256="def",
        chunk_index=0,
        char_start=0,
        char_end=100,
        parser_version="parser-1.0.0",
        scanner_version="scanner-1.0.0",
        policy_version=1,
        embedding_model="all-MiniLM-L6-v2",
    )
    policy = PolicyConfig()
    assert prov.policy_version == 1
    assert policy.review_threshold < policy.quarantine_threshold < policy.reject_threshold
    assert Decision.QUARANTINE.value == ChunkStatus.QUARANTINE.value


def test_settings_ensure_dirs(tmp_path) -> None:
    settings = Settings(
        data_dir=tmp_path / "rt",
        sqlite_path=tmp_path / "rt" / "db.sqlite",
        chroma_dir=tmp_path / "rt" / "chroma",
        archive_dir=tmp_path / "rt" / "archive",
    )
    settings.ensure_dirs()
    assert settings.chroma_dir.is_dir()
    assert settings.archive_dir.is_dir()
