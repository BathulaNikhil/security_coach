"""Phase 1 — assessment lifecycle transitions."""

from security_coach.core.lifecycle import AssessmentPhase, AssessmentRecord
import pytest


def test_happy_path_transitions():
    r = AssessmentRecord.create(project_id="p1", mode="url", target_metadata={"u": "http://x"})
    assert r.phase == AssessmentPhase.CREATED
    assert r.id
    r.transition(AssessmentPhase.VALIDATING)
    r.transition(AssessmentPhase.RUNNING)
    r.transition(AssessmentPhase.EVIDENCE_COLLECTION)
    r.transition(AssessmentPhase.EVALUATING)
    r.transition(AssessmentPhase.COMPLETED)
    assert r.completed_at
    assert r.phase == AssessmentPhase.COMPLETED


def test_illegal_transition_raises():
    r = AssessmentRecord.create(project_id="p1", mode="url")
    with pytest.raises(ValueError):
        r.transition(AssessmentPhase.COMPLETED)


def test_failed_and_cancelled():
    r = AssessmentRecord.create(project_id="p1", mode="repo")
    r.transition(AssessmentPhase.VALIDATING)
    r.transition(AssessmentPhase.FAILED, reason="boom")
    assert r.phase == AssessmentPhase.FAILED
    assert r.completed_at

    r2 = AssessmentRecord.create(project_id="p1", mode="url")
    r2.transition(AssessmentPhase.CANCELLED)
    assert r2.phase == AssessmentPhase.CANCELLED


def test_partially_completed_path():
    r = AssessmentRecord.create(project_id="p1", mode="project")
    r.transition(AssessmentPhase.VALIDATING)
    r.transition(AssessmentPhase.RUNNING)
    r.transition(AssessmentPhase.PARTIALLY_COMPLETED, reason="errors")
    assert r.phase == AssessmentPhase.PARTIALLY_COMPLETED


def test_roundtrip_dict():
    r = AssessmentRecord.create(project_id="p1", mode="url", target_metadata={"a": 1})
    d = r.to_dict()
    r2 = AssessmentRecord.from_dict(d)
    assert r2.id == r.id
    assert r2.phase == r.phase
    assert r2.target_metadata == {"a": 1}
