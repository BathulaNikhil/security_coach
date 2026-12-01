"""Phase 1 — Secured status gates (complete vs partial, stale evidence)."""

from security_coach.catalog_matrix import build_assessment_coverage
from security_coach.secured import compute_project_secured, compute_secured_badge


def test_partial_assessment_not_secured():
    cm = build_assessment_coverage([])
    badge = compute_secured_badge(cm, assessment_complete=False)
    assert badge["secured"] is False
    assert badge["badge"] == "Partial"
    assert badge["assessment_complete"] is False


def test_stale_evidence_blocks_secured():
    cm = build_assessment_coverage([])
    # Force closed matrix artificially is hard; just verify stale gate is reported
    badge = compute_project_secured(
        cm,
        assessment_complete=True,
        evidence_records=[{"freshness": "stale"}],
    )
    assert badge["stale_evidence"] >= 1
    assert badge["secured"] is False


def test_manual_reviews_block_secured():
    cm = build_assessment_coverage([])
    badge = compute_secured_badge(cm, assessment_complete=True)
    # Empty findings → all Manual in matrix → not secured
    assert badge["secured"] is False
    assert badge["manual"] > 0 or badge["open"] > 0
