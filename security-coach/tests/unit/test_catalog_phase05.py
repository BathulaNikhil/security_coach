from security_coach.catalog import checklist_items, load_check_map, load_remediation, wstg_cases
from security_coach.catalog_validate import validate_catalogs
from security_coach.checks.base import all_checks
from security_coach.models import Finding, Severity, Status
from security_coach.result_policy import (
    status_counts_as_pass_evidence,
    validate_finding_status,
)
from security_coach.static import run_project_assessment, run_repo_assessment, run_repo_assessment_safe
from security_coach.runner import run_assessment_safe


def test_validate_catalogs_206_and_remediations():
    r = validate_catalogs()
    assert r["ok"] is True, r["errors"]
    assert r["checklist_70"] == 70
    assert r["wstg_136"] == 136
    assert r["total_206"] == 206
    assert r["probes"] == 40
    assert r["remediation_entries"] == 40
    assert r["missing_remediation_count"] == 0
    assert r["errors"] == []


def test_every_probe_has_remediation():
    rem = load_remediation()["items"]
    probes = set()
    for c in all_checks():
        spec = getattr(c, "spec", None)
        cid = getattr(spec, "check_id", None) or getattr(c, "check_id", None)
        if cid:
            probes.add(cid)
    assert probes <= set(rem.keys())


def test_no_duplicate_catalog_ids():
    c_ids = [int(x["id"]) for x in checklist_items()]
    w_ids = [str(x["id"]).upper() for x in wstg_cases()]
    assert len(c_ids) == len(set(c_ids)) == 70
    assert len(w_ids) == len(set(w_ids)) == 136


def test_check_map_refs_valid():
    c_ids = {int(x["id"]) for x in checklist_items()}
    w_ids = {str(x["id"]).upper() for x in wstg_cases()}
    checks = load_check_map()["checks"]
    for pid, meta in checks.items():
        for cid in meta.get("checklist_ids") or []:
            assert int(cid) in c_ids
        for wid in meta.get("wstg_ids") or []:
            assert str(wid).upper() in w_ids


def test_pass_without_evidence_rejected():
    f = Finding(check_id="transport.https", title="t", status=Status.PASS, severity=Severity.INFO)
    assert validate_finding_status(f)


def test_na_requires_justification():
    f = Finding(check_id="x", title="t", status=Status.NA, severity=Severity.INFO)
    errs = validate_finding_status(f)
    assert any("justification" in e for e in errs)


def test_blocked_manual_never_pass_evidence():
    assert status_counts_as_pass_evidence(Status.BLOCKED) is False
    assert status_counts_as_pass_evidence(Status.MANUAL) is False
    assert status_counts_as_pass_evidence(Status.ERROR) is False
    assert status_counts_as_pass_evidence(Status.PASS) is True


def test_engines_importable():
    assert callable(run_repo_assessment)
    assert callable(run_repo_assessment_safe)
    assert callable(run_project_assessment)
    assert callable(run_assessment_safe)
