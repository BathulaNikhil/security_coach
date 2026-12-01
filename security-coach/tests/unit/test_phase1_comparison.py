"""Phase 1 — assessment comparison (absence ≠ resolved)."""

from security_coach.core.comparison import compare_assessments, finding_identity


def test_finding_identity_uses_rule_and_path():
    assert finding_identity({"check_id": "a", "file_path": "x.py"}) == "a|x.py"
    assert finding_identity({"rule_id": "b"}) == "b"


def test_new_persistent_resolved_reopened():
    baseline = {
        "findings": [
            {"check_id": "headers.csp", "status": "Fail", "severity": "high"},
            {"check_id": "tls.https", "status": "Pass", "severity": "info"},
            {"check_id": "cookies.secure", "status": "Fail", "severity": "medium"},
        ]
    }
    current = {
        "findings": [
            {"check_id": "headers.csp", "status": "Fail", "severity": "medium"},  # persistent + sev change
            {"check_id": "tls.https", "status": "Fail", "severity": "info"},  # reopened
            {"check_id": "cookies.secure", "status": "Pass", "severity": "medium"},  # resolved
            {"check_id": "cors.origin", "status": "Fail", "severity": "low"},  # new
        ]
    }
    diff = compare_assessments(baseline, current)
    assert diff["summary"]["persistent"] == 1
    assert diff["summary"]["reopened"] == 1
    assert diff["summary"]["resolved"] == 1
    assert diff["summary"]["new"] == 1
    assert diff["summary"]["changed_severity"] >= 1


def test_missing_not_resolved():
    baseline = {
        "findings": [
            {"check_id": "secret.hardcoded", "status": "Fail", "file_path": "a.py"},
        ]
    }
    current = {"findings": []}
    diff = compare_assessments(baseline, current)
    assert diff["summary"]["resolved"] == 0
    assert diff["summary"]["absent_not_resolved"] == 1
    assert diff["absent_not_resolved"][0]["id"] == finding_identity(
        {"check_id": "secret.hardcoded", "file_path": "a.py"}
    )


def test_changed_control_status():
    baseline = {
        "findings": [],
        "meta": {
            "coverage_matrix": {
                "checklist_70": {
                    "items": [{"catalog_id": 1, "status": "Manual"}],
                    "summary": {},
                },
                "wstg_136": {"items": [], "summary": {}},
            }
        },
    }
    current = {
        "findings": [],
        "meta": {
            "coverage_matrix": {
                "checklist_70": {
                    "items": [{"catalog_id": 1, "status": "Pass"}],
                    "summary": {},
                },
                "wstg_136": {"items": [], "summary": {}},
            }
        },
    }
    diff = compare_assessments(baseline, current)
    assert diff["summary"]["changed_control_status"] == 1
