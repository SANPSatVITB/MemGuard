"""Tests for FirewallPolicyEngine invariants."""

from memguard.models import (
    ChunkCandidate,
    ChunkScanResult,
    Decision,
    DocumentScanResult,
    Finding,
    PolicyConfig,
    Severity,
)
from memguard.policy.engine import FirewallPolicyEngine


def _scan(risk: int, sev: Severity) -> DocumentScanResult:
    chunk = ChunkCandidate(chunk_index=0, char_start=0, char_end=10, text="x" * 10, chunk_sha256="h")
    finding = (
        [
            Finding(
                rule_id="T-1",
                category="test",
                severity=sev,
                confidence=0.9,
                weight=risk,
                char_start=0,
                char_end=10,
                excerpt="x" * 10,
                explanation="test finding",
            )
        ]
        if sev != Severity.NONE
        else []
    )
    return DocumentScanResult(
        doc_id="doc_1",
        chunk_results=[ChunkScanResult(chunk=chunk, content_risk=risk, max_severity=sev, findings=finding)],
        content_risk=risk,
        max_severity=sev,
        scanner_version="scanner-1.0.0",
    )


def test_unscanned_content_fails_closed() -> None:
    engine = FirewallPolicyEngine()
    ev = engine.evaluate(None, source_trust=100, policy=PolicyConfig())
    assert ev.decision == Decision.REJECT
    assert ev.blocked_from_embedding is True


def test_high_source_trust_never_overrides_high_or_critical_findings() -> None:
    engine = FirewallPolicyEngine()
    policy = PolicyConfig()

    ev_high = engine.evaluate(_scan(70, Severity.HIGH), source_trust=100, policy=policy)
    assert ev_high.decision == Decision.QUARANTINE
    assert ev_high.blocked_from_embedding is True

    ev_crit = engine.evaluate(_scan(95, Severity.CRITICAL), source_trust=100, policy=policy)
    assert ev_crit.decision == Decision.REJECT
    assert ev_crit.blocked_from_embedding is True


def test_review_and_allow_decisions() -> None:
    engine = FirewallPolicyEngine()
    policy = PolicyConfig(review_threshold=35, quarantine_threshold=65, reject_threshold=92)

    assert engine.evaluate(_scan(10, Severity.NONE), source_trust=80, policy=policy).decision == Decision.ALLOW
    assert engine.evaluate(_scan(45, Severity.MEDIUM), source_trust=50, policy=policy).decision == Decision.REVIEW
