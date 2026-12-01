"""Phase 12 — automation feasibility registry integrity (no coverage promotion)."""

from __future__ import annotations

from security_coach.automation_feasibility import (
    VALID_FEASIBILITY,
    validate_automation_feasibility,
)
from security_coach.catalog import load_automation_feasibility
from security_coach.core.control_intelligence import all_controls


def test_feasibility_registry_loads_and_covers_206():
    raw = load_automation_feasibility()
    assert isinstance(raw, dict)
    assert raw.get("_error") is None
    controls = raw["controls"]
    assert len(controls) == 206
    ids = [c["control_id"] for c in controls]
    assert len(set(ids)) == 206


def test_feasibility_registry_matches_catalog_ids():
    raw = load_automation_feasibility()
    reg = {c["control_id"] for c in raw["controls"]}
    live = {c["control_id"] for c in all_controls()}
    assert reg == live


def test_feasibility_categories_and_rationales():
    raw = load_automation_feasibility()
    for c in raw["controls"]:
        assert c["feasibility"] in VALID_FEASIBILITY
        assert c["current_classification"] in {"AUTOMATED", "PARTIAL", "MANUAL", "UNSUPPORTED"}
        assert (c.get("rationale") or "").strip()
        assert isinstance(c.get("evidence_requirements"), dict)
        assert "pass" in c["evidence_requirements"]


def test_planned_not_counted_as_implemented():
    raw = load_automation_feasibility()
    for c in raw["controls"]:
        if c.get("planned_only"):
            assert c["current_classification"] == "MANUAL"
            assert c.get("implemented_automation") is False


def test_validate_automation_feasibility_ok_and_honesty_unchanged():
    result = validate_automation_feasibility()
    assert result["ok"] is True, result.get("errors")
    assert result["control_count"] == 206
    honesty = result["baseline_honesty"]
    # Phase 18: +3 PARTIAL (CLNT-09, CLNT-18, WASM-01) on Phase 17 baseline
    assert honesty["AUTOMATED"] == 25
    assert honesty["PARTIAL"] == 45
    assert honesty["MANUAL"] == 134
    assert honesty["UNSUPPORTED"] == 2
    assert sum(honesty.values()) == 206


def test_transport_decisions_preserved():
    from security_coach.automation_feasibility import TRANSPORT_PRESERVED_IDS

    raw = load_automation_feasibility()
    by_id = {c["control_id"]: c for c in raw["controls"]}
    assert set(raw.get("transport_preserved_ids") or []) == set(TRANSPORT_PRESERVED_IDS)
    for cid in TRANSPORT_PRESERVED_IDS:
        row = by_id[cid]
        assert row.get("domain_audit") == "transport"
        assert row.get("audit_version") == "12.1-transport"
        assert (row.get("rationale") or "").strip()
        assert row["current_classification"] in {"AUTOMATED", "PARTIAL", "MANUAL", "UNSUPPORTED"}


def test_phase12_2_every_control_has_scenario_and_domain():
    raw = load_automation_feasibility()
    assert raw.get("phase12_2_audited_count") == 190
    for c in raw["controls"]:
        assert (c.get("test_scenario") or "").strip()
        assert (c.get("domain_audit") or "").strip()
        assert (c.get("proposed_engine") or "").strip()
        assert isinstance(c.get("prerequisites"), list)
        assert isinstance(c.get("false_positive_risks"), list)


def test_docs_automation_phase12_exist():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    docs = root / "docs" / "automation"
    for name in (
        "PHASE12_AUTOMATION_FEASIBILITY_AUDIT.md",
        "AUTOMATION_ENGINE_ARCHITECTURE.md",
        "AUTOMATION_ROADMAP.md",
        "HUMAN_VERIFICATION_CATALOG.md",
        "AUTOMATION_COVERAGE_BASELINE.md",
    ):
        assert (docs / name).is_file(), name
        text = (docs / name).read_text(encoding="utf-8")
        assert "12" in text
