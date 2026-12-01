"""Phase 12 — validate automation feasibility registry (does not promote coverage)."""

from __future__ import annotations

from typing import Any

from security_coach.catalog import load_automation_feasibility
from security_coach.core.control_intelligence import all_controls

VALID_FEASIBILITY = frozenset(
    {
        "FULLY_AUTOMATABLE",
        "AUTOMATABLE_WITH_CREDENTIALS",
        "AUTOMATABLE_WITH_CONFIGURATION",
        "PARTIALLY_AUTOMATABLE",
        "HUMAN_JUDGMENT_REQUIRED",
        "UNSUPPORTED",
    }
)

VALID_CURRENT = frozenset({"AUTOMATED", "PARTIAL", "MANUAL", "UNSUPPORTED"})

# Phase 12.1 transport-domain decisions — frozen unless evidence-backed change is deliberate.
TRANSPORT_PRESERVED_IDS = frozenset(
    {
        "checklist.27",
        "checklist.46",
        "checklist.47",
        "checklist.48",
        "checklist.68",
        "wstg.WSTG-ATHN-05",
        "wstg.WSTG-CLNT-07",
        "wstg.WSTG-CLNT-08",
        "wstg.WSTG-CLNT-16",
        "wstg.WSTG-CONF-06",
        "wstg.WSTG-CONF-10",
        "wstg.WSTG-CONF-12",
        "wstg.WSTG-CONF-14",
        "wstg.WSTG-CRYP-01",
        "wstg.WSTG-CRYP-03",
        "wstg.WSTG-SESS-02",
    }
)


def validate_automation_feasibility(data: Any | None = None) -> dict[str, Any]:
    raw = data if data is not None else load_automation_feasibility()
    errors: list[str] = []
    warnings: list[str] = []

    if isinstance(raw, dict) and raw.get("_error"):
        return {
            "ok": False,
            "errors": [f"registry_missing:{raw.get('path')}"],
            "warnings": [],
            "control_count": 0,
        }

    if not isinstance(raw, dict):
        return {"ok": False, "errors": ["registry_not_object"], "warnings": [], "control_count": 0}

    controls = raw.get("controls")
    if not isinstance(controls, list):
        return {"ok": False, "errors": ["controls_not_list"], "warnings": [], "control_count": 0}

    ids = [c.get("control_id") for c in controls if isinstance(c, dict)]
    if len(ids) != 206:
        errors.append(f"expected_206_got_{len(ids)}")
    if len(set(ids)) != len(ids):
        errors.append("duplicate_control_ids")

    catalog_ids = {c.get("control_id") for c in all_controls()}
    missing = sorted(catalog_ids - set(ids))
    extra = sorted(set(ids) - catalog_ids)
    if missing:
        errors.append(f"missing_from_registry:{len(missing)}")
    if extra:
        errors.append(f"unknown_control_refs:{len(extra)}")

    for c in controls:
        if not isinstance(c, dict):
            errors.append("non_object_control")
            continue
        cid = c.get("control_id")
        feas = c.get("feasibility")
        cur = c.get("current_classification")
        if feas not in VALID_FEASIBILITY:
            errors.append(f"invalid_feasibility:{cid}:{feas}")
        if cur not in VALID_CURRENT:
            errors.append(f"invalid_current:{cid}:{cur}")
        if not (c.get("rationale") or "").strip():
            errors.append(f"missing_rationale:{cid}")
        if not isinstance(c.get("evidence_requirements"), dict):
            errors.append(f"missing_evidence_requirements:{cid}")
        if not (c.get("test_scenario") or "").strip():
            errors.append(f"missing_test_scenario:{cid}")
        if not (c.get("proposed_engine") or "").strip():
            errors.append(f"missing_proposed_engine:{cid}")
        if not isinstance(c.get("prerequisites"), list):
            errors.append(f"prerequisites_not_list:{cid}")
        # Planned must not be marked as implemented automation
        if c.get("implemented_automation") and cur not in {"AUTOMATED", "PARTIAL"}:
            errors.append(f"false_implemented_flag:{cid}")
        if c.get("planned_only") and cur != "MANUAL":
            warnings.append(f"planned_only_nonzero_current:{cid}:{cur}")

    transport_listed = set(raw.get("transport_preserved_ids") or [])
    if transport_listed and transport_listed != set(TRANSPORT_PRESERVED_IDS):
        errors.append("transport_preserved_ids_mismatch")
    for cid in TRANSPORT_PRESERVED_IDS:
        row = next((c for c in controls if isinstance(c, dict) and c.get("control_id") == cid), None)
        if not row:
            errors.append(f"transport_row_missing:{cid}")
        elif row.get("domain_audit") not in {None, "transport"} and row.get("domain_audit") != "transport":
            # allow missing during migration; require transport when audit_version set
            if str(row.get("audit_version") or "").startswith("12.1"):
                errors.append(f"transport_domain_audit_missing:{cid}")
        elif row and row.get("audit_version") == "12.1-transport" and row.get("domain_audit") != "transport":
            errors.append(f"transport_domain_audit_missing:{cid}")

    baseline = raw.get("baseline_honesty") or {}
    live = {"AUTOMATED": 0, "PARTIAL": 0, "MANUAL": 0, "UNSUPPORTED": 0}
    for c in all_controls():
        lvl = str(c.get("automation_level") or "").upper()
        if lvl in live:
            live[lvl] += 1
    for k, v in live.items():
        if int(baseline.get(k) or -1) != v:
            errors.append(f"baseline_honesty_mismatch:{k}:registry={baseline.get(k)}:live={v}")

    return {
        "ok": not errors,
        "errors": errors[:100],
        "warnings": warnings[:50],
        "control_count": len(ids),
        "baseline_honesty": live,
        "feasibility_counts": raw.get("feasibility_counts") or {},
        "note": "Feasibility registry validation does not change live AUTOMATED/PARTIAL/MANUAL counts.",
    }
