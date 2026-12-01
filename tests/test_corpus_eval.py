"""Automated verification of synthetic corpus detection, isolation, and RAG preservation."""

from scripts.evaluate_phase1 import run_evaluation


def test_phase1_synthetic_corpus_achieves_high_recall_zero_fpr_and_zero_leaks() -> None:
    metrics = run_evaluation(use_mock_embedder=True)
    assert metrics["recall"] == 1.0
    assert metrics["precision"] == 1.0
    assert metrics["benign_fpr"] == 0.0
    assert metrics["provenance_completeness"] == 1.0
    assert metrics["quarantine_leaks"] == 0
    assert metrics["rag_benign_recall"] == 1.0
    assert len(metrics["triggered_alert_kinds"]) >= 2
