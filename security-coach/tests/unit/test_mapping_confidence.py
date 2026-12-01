from security_coach.catalog import load_check_map
from security_coach.catalog_matrix import build_assessment_coverage
from security_coach.models import Finding, Severity, Status
from security_coach.result_policy import catalog_row_may_auto_pass, mapping_confidence_for

_VALID = {"DIRECT", "PARTIAL", "INDIRECT", "UNSUPPORTED"}


def test_every_mapping_has_confidence_and_evidence():
    checks = load_check_map()["checks"]
    assert len(checks) == 40
    for pid, meta in checks.items():
        conf = str(meta.get("confidence") or "").upper()
        assert conf in _VALID, pid
        assert str(meta.get("evidence_required") or "").strip(), pid
        assert meta.get("strategy"), pid


def test_confidence_counts():
    checks = load_check_map()["checks"]
    counts = {k: 0 for k in _VALID}
    for meta in checks.values():
        counts[str(meta["confidence"]).upper()] += 1
    assert sum(counts.values()) == 40
    assert counts["DIRECT"] >= 1
    assert counts["PARTIAL"] >= 1


def test_partial_pass_does_not_auto_close_catalog_row():
    # headers.cache_control is INDIRECT/PARTIAL → ATHN-05 should not auto Pass
    conf = mapping_confidence_for("headers.cache_control")
    assert conf in {"PARTIAL", "INDIRECT", "UNSUPPORTED"}
    assert catalog_row_may_auto_pass(["headers.cache_control"]) is False
    findings = [
        Finding(
            check_id="headers.cache_control",
            title="cache",
            status=Status.PASS,
            severity=Severity.INFO,
            detail="Cache-Control observed",
            evidence={"header": "no-store"},
        )
    ]
    cov = build_assessment_coverage(findings)
    rows = [r for r in cov["wstg_136"]["items"] if r["catalog_id"] == "WSTG-ATHN-05"]
    assert rows
    assert rows[0]["status"] == "Manual"
    assert rows[0].get("mapping_confidence") in {"PARTIAL", "INDIRECT", "UNSUPPORTED"}


def test_direct_pass_can_close_catalog_row():
    assert mapping_confidence_for("transport.https") == "DIRECT"
    findings = [
        Finding(
            check_id="transport.https",
            title="https",
            status=Status.PASS,
            severity=Severity.INFO,
            detail="https ok",
            evidence={"scheme": "https"},
        )
    ]
    cov = build_assessment_coverage(findings)
    # checklist 46 and 48 may have other probes; at least row with only https or including it
    # WSTG-CRYP-01 is mapped from several — if any DIRECT pass and no fail, may still be Manual if mixed.
    # Checklist item that is solely/best covered: use exposure.env → checklist 2 is DIRECT
    findings2 = [
        Finding(
            check_id="exposure.env",
            title="env",
            status=Status.PASS,
            severity=Severity.INFO,
            detail="/.env blocked",
            evidence={"status": 404},
        )
    ]
    cov2 = build_assessment_coverage(findings2)
    row2 = [r for r in cov2["checklist_70"]["items"] if int(r["catalog_id"]) == 2][0]
    assert row2["status"] == "Pass"
    assert row2.get("mapping_confidence") == "DIRECT"
