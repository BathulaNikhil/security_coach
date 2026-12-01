"""Detailed multi-axis coverage reporting (Phase 5).

Metrics stay separate — never merged into one misleading percentage.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from security_coach.catalog_matrix import build_implementation_matrix
from security_coach.catalog_validate import validate_catalogs
from security_coach.core.control_intelligence import (
    AUTOMATION_AUTOMATED,
    AUTOMATION_MANUAL,
    AUTOMATION_PARTIAL,
    AUTOMATION_UNSUPPORTED,
    all_controls,
    ensure_control_intelligence_file,
    load_mapping_audit_raw,
)
from security_coach.models import Finding, Status
from security_coach.store import get_assessment


def _pct(n: int, total: int) -> float:
    if total <= 0:
        return 0.0
    return round(100.0 * n / total, 2)


def _group_counts(controls: list[dict[str, Any]], key: str) -> dict[str, dict[str, int]]:
    groups: dict[str, Counter[str]] = {}
    for c in controls:
        g = str(c.get(key) or "unknown")
        groups.setdefault(g, Counter())[str(c.get("automation_level"))] += 1
    return {g: dict(cnt) for g, cnt in sorted(groups.items())}


def build_coverage_report(
    *,
    assessment_id: str | None = None,
    by: str | None = None,
) -> dict[str, Any]:
    intel = ensure_control_intelligence_file()
    controls = all_controls()
    total = len(controls)
    auto_levels = Counter(c["automation_level"] for c in controls)
    conf_levels = Counter(c["mapping_confidence"] for c in controls)

    dyn_auto = sum(1 for c in controls if c["dynamic_check_references"] and c["automation_level"] == AUTOMATION_AUTOMATED)
    dyn_any = sum(1 for c in controls if c["dynamic_check_references"])
    static_any = sum(1 for c in controls if c["static_rule_references"])
    static_auto = sum(
        1
        for c in controls
        if c["static_rule_references"] and c["automation_level"] == AUTOMATION_AUTOMATED
    )
    manual_ready = sum(
        1
        for c in controls
        if c["automation_level"] in (AUTOMATION_MANUAL, AUTOMATION_PARTIAL)
        and c.get("manual_procedure_reference")
    )
    unsupported = auto_levels.get(AUTOMATION_UNSUPPORTED, 0)
    rem_complete = sum(1 for c in controls if c.get("remediation_reference"))
    verify_ready = sum(1 for c in controls if c.get("verification_requirements"))

    validation = validate_catalogs()
    matrix = build_implementation_matrix()
    audit = load_mapping_audit_raw()
    audit_summary = audit.get("summary") if isinstance(audit, dict) else {}

    catalog_completeness = {
        "total_controls": total,
        "checklist_70": 70,
        "wstg_136": 136,
        "validated_ok": bool(validation.get("ok")),
        "pct_catalog_present": _pct(total, 206),
    }
    dynamic_automation = {
        "controls_with_dynamic_refs": dyn_any,
        "controls_automated_via_dynamic_direct": dyn_auto,
        "pct_with_dynamic_refs": _pct(dyn_any, total),
        "pct_automated_direct": _pct(dyn_auto, total),
        "probe_mappings": validation.get("check_map_entries"),
    }
    static_automation = {
        "controls_with_static_refs": static_any,
        "controls_automated_via_static_direct": static_auto,
        "pct_with_static_refs": _pct(static_any, total),
        "note": "Static rule refs come from static/rules.py control_ids; not claimed as full SAST coverage.",
    }
    manual_readiness = {
        "manual_or_partial_with_procedure": manual_ready,
        "pct_manual_ready": _pct(manual_ready, total),
        "procedures_expected": auto_levels.get(AUTOMATION_MANUAL, 0)
        + auto_levels.get(AUTOMATION_PARTIAL, 0),
    }
    combined_capability = {
        "automated": auto_levels.get(AUTOMATION_AUTOMATED, 0),
        "partial": auto_levels.get(AUTOMATION_PARTIAL, 0),
        "manual": auto_levels.get(AUTOMATION_MANUAL, 0),
        "unsupported": unsupported,
        "pct_automated": _pct(auto_levels.get(AUTOMATION_AUTOMATED, 0), total),
        "pct_partial": _pct(auto_levels.get(AUTOMATION_PARTIAL, 0), total),
        "pct_manual": _pct(auto_levels.get(AUTOMATION_MANUAL, 0), total),
        "pct_unsupported": _pct(unsupported, total),
        "note": "Do not sum these into a single 'covered' percentage.",
    }
    evidence_quality = {
        "policy": "PASS requires sufficient fresh positive evidence; missing ≠ Pass; stale ≠ current Pass",
        "indirect_cannot_pass": True,
        "partial_cannot_pass_alone": True,
    }
    mapping_confidence = {
        "by_control_best_confidence": dict(conf_levels),
        "probe_audit_summary": audit_summary or intel.get("mapping_confidence_breakdown"),
        "weak_mappings": sum(
            1 for c in controls if c["mapping_confidence"] in ("INDIRECT", "UNSUPPORTED")
        ),
    }
    remediation_completeness = {
        "controls_with_remediation_ref": rem_complete,
        "pct": _pct(rem_complete, total),
        "probe_remediations": validation.get("remediation_entries"),
    }
    verification_readiness = {
        "controls_with_verification_requirements": verify_ready,
        "pct": _pct(verify_ready, total),
    }

    assessed = pending = insufficient = stale = applicable = not_applicable = 0
    assessment_block: dict[str, Any] | None = None
    if assessment_id:
        a = get_assessment(assessment_id)
        if not a:
            return {"ok": False, "error": "not_found", "assessment_id": assessment_id}
        from security_coach.core.control_evaluator import evaluate_all_controls, evidence_is_stale

        evaluated = evaluate_all_controls(a.findings, assessment_id=assessment_id)
        for row in evaluated.get("controls") or []:
            st = row.get("control_result")
            if st in (Status.PASS.value, Status.FAIL.value, Status.NA.value):
                assessed += 1
            elif st == Status.MANUAL.value:
                pending += 1
            if row.get("evaluation_rationale") in (
                "absent_check_is_not_pass",
                "no automated evidence; manual procedure required",
            ):
                insufficient += 1
            appl = row.get("applicability") or {}
            if appl.get("decision") == "applicable":
                applicable += 1
            elif appl.get("decision") == "not_applicable":
                not_applicable += 1
        for f in a.findings:
            ev = f.evidence or {}
            ts = None
            if isinstance(ev, dict):
                ts = ev.get("collected_at") or (ev.get("manual_submission") or {}).get("at")
            if f.status == Status.PASS and evidence_is_stale(ts):
                stale += 1
        assessment_block = {
            "assessment_id": assessment_id,
            "assessed_controls": assessed,
            "pending_controls": pending,
            "controls_without_sufficient_evidence": insufficient,
            "controls_with_stale_pass_evidence": stale,
            "applicable_controls": applicable,
            "not_applicable_controls": not_applicable,
            "by_result": evaluated.get("by_result"),
        }

    # Distinct honesty axes — never collapse into one coverage %
    theoretical_feasibility = {
        "axis": "theoretical_feasibility",
        "definition": (
            "What could be automated in principle (feasibility registry / design intent). "
            "Not proof that a probe exists or that an assessment validated the control."
        ),
        "source": "automation_feasibility registry when present",
        "note": "Do not equate feasibility with implemented probes or validated assessment coverage.",
    }
    try:
        from security_coach.automation_feasibility import validate_automation_feasibility
        from security_coach.catalog import load_automation_feasibility

        raw_feas = load_automation_feasibility()
        feas_val = validate_automation_feasibility(raw_feas)
        theoretical_feasibility["feasibility_counts"] = feas_val.get("feasibility_counts") or (
            raw_feas.get("feasibility_counts") if isinstance(raw_feas, dict) else {}
        )
        theoretical_feasibility["control_rows"] = feas_val.get("control_count")
        theoretical_feasibility["registry_ok"] = bool(feas_val.get("ok"))
    except Exception as exc:  # pragma: no cover - optional registry
        theoretical_feasibility["load_error"] = str(exc)[:160]

    implemented_probes = {
        "axis": "implemented_probes",
        "definition": (
            "Concrete dynamic check_ids / static rule_ids wired into engines and mapped to controls."
        ),
        "controls_with_dynamic_refs": dyn_any,
        "controls_with_static_refs": static_any,
        "probe_mappings": validation.get("check_map_entries"),
        "note": "Implemented ≠ every run validates those controls for a given target.",
    }

    automation_classification = {
        "axis": "automation_classification",
        "definition": (
            "Catalog honesty labels AUTOMATED/PARTIAL/MANUAL/UNSUPPORTED on control intelligence rows."
        ),
        "AUTOMATED": auto_levels.get(AUTOMATION_AUTOMATED, 0),
        "PARTIAL": auto_levels.get(AUTOMATION_PARTIAL, 0),
        "MANUAL": auto_levels.get(AUTOMATION_MANUAL, 0),
        "UNSUPPORTED": unsupported,
        "note": "Classification is registry metadata — not a measured pass rate from a lab run.",
    }

    validated_assessment_coverage = {
        "axis": "validated_assessment_coverage",
        "definition": (
            "Per-assessment evaluator outcomes when assessment_id is supplied "
            "(PASS/FAIL/NA/MANUAL with evidence rules). Absent assessment_id ⇒ not measured."
        ),
        "assessment_id": assessment_id,
        "measured": assessment_block is not None,
        "results": assessment_block,
        "note": "Never invent validated coverage from catalog percentages alone.",
    }

    report: dict[str, Any] = {
        "ok": True,
        "schema_note": "Phase 25 metric axes — theoretical_feasibility ≠ implemented_probes ≠ "
        "automation_classification ≠ validated_assessment_coverage",
        "metric_axes": {
            "theoretical_feasibility": theoretical_feasibility,
            "implemented_probes": implemented_probes,
            "automation_classification": automation_classification,
            "validated_assessment_coverage": validated_assessment_coverage,
        },
        "total_controls": total,
        # Back-compat key (same counts as automation_classification axis)
        "automation_classification": {
            "AUTOMATED": auto_levels.get(AUTOMATION_AUTOMATED, 0),
            "PARTIAL": auto_levels.get(AUTOMATION_PARTIAL, 0),
            "MANUAL": auto_levels.get(AUTOMATION_MANUAL, 0),
            "UNSUPPORTED": unsupported,
        },
        "A_catalog_completeness": catalog_completeness,
        "B_dynamic_automation": dynamic_automation,
        "C_static_automation": static_automation,
        "D_manual_assessment_readiness": manual_readiness,
        "E_combined_assessment_capability": combined_capability,
        "F_evidence_quality": evidence_quality,
        "G_mapping_confidence": mapping_confidence,
        "H_remediation_completeness": remediation_completeness,
        "I_verification_readiness": verification_readiness,
        "implementation_matrix_totals": {
            "checklist_with_automation": matrix["checklist_70"]["with_automation"],
            "checklist_manual_only": matrix["checklist_70"]["manual_only"],
            "wstg_with_automation": matrix["wstg_136"]["with_automation"],
            "wstg_manual_only": matrix["wstg_136"]["manual_only"],
        },
        "assessment": assessment_block,
        "limitations": [
            "206 catalog entries ≠ 206 automated controls",
            "Separate metric axes must not be collapsed into one coverage %",
            "theoretical_feasibility ≠ implemented_probes ≠ automation_classification ≠ validated coverage",
            "Workspace isolation remains directory_copy unless OS sandbox tooling is explicitly enabled",
        ],
    }

    if by == "category":
        report["grouped_by_category"] = _group_counts(controls, "category")
    elif by == "stack":
        # Stack grouping uses applicable_stacks when set; else unknown
        stacked: dict[str, Counter[str]] = {}
        for c in controls:
            stacks = c.get("applicable_stacks") or ["unknown"]
            if not stacks:
                stacks = ["unknown"]
            for s in stacks:
                stacked.setdefault(str(s), Counter())[c["automation_level"]] += 1
        report["grouped_by_stack"] = {k: dict(v) for k, v in sorted(stacked.items())}
    elif by == "engine":
        report["grouped_by_engine"] = {
            "dynamic": {
                "controls_with_refs": dyn_any,
                "automated": dyn_auto,
            },
            "static": {
                "controls_with_refs": static_any,
                "automated": static_auto,
            },
            "manual": {
                "controls": auto_levels.get(AUTOMATION_MANUAL, 0)
                + auto_levels.get(AUTOMATION_PARTIAL, 0),
            },
        }
    elif by == "source_catalog":
        report["grouped_by_source_catalog"] = _group_counts(controls, "source_catalog")
    elif by == "automation":
        report["grouped_by_automation"] = dict(auto_levels)
    elif by == "severity":
        report["grouped_by_severity"] = _group_counts(controls, "severity")

    return report


def coverage_for_findings(findings: list[Finding]) -> dict[str, Any]:
    """Lightweight assessment-tied coverage using evaluator."""
    from security_coach.core.control_evaluator import evaluate_all_controls

    return evaluate_all_controls(findings)
