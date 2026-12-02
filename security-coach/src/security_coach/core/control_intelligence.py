"""Normalized control intelligence over checklist-70 + WSTG-136 (Phase 5).

Does not rewrite source catalogs. Automation classification is honest:
mapping a probe/rule ≠ AUTOMATED unless confidence supports sufficient evidence.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Any

from security_coach.catalog import (
    checklist_items,
    clear_catalog_cache,
    load_check_map,
    load_json_cached,
    load_remediation,
    wstg_cases,
)

AUTOMATION_AUTOMATED = "AUTOMATED"
AUTOMATION_PARTIAL = "PARTIAL"
AUTOMATION_MANUAL = "MANUAL"
AUTOMATION_UNSUPPORTED = "UNSUPPORTED"

_VALID_AUTOMATION = frozenset(
    {
        AUTOMATION_AUTOMATED,
        AUTOMATION_PARTIAL,
        AUTOMATION_MANUAL,
        AUTOMATION_UNSUPPORTED,
    }
)

_CONF_RANK = {"DIRECT": 0, "PARTIAL": 1, "INDIRECT": 2, "UNSUPPORTED": 3}


@dataclass
class ControlIntelligence:
    control_id: str
    title: str
    description: str
    source_catalog: str
    source_reference: str
    category: str
    severity: str
    applicable_stacks: list[str] = field(default_factory=list)
    applicability_conditions: list[str] = field(default_factory=list)
    dynamic_check_references: list[str] = field(default_factory=list)
    static_rule_references: list[str] = field(default_factory=list)
    manual_procedure_reference: str = ""
    evidence_requirements: dict[str, Any] = field(default_factory=dict)
    remediation_reference: str = ""
    verification_requirements: list[str] = field(default_factory=list)
    automation_level: str = AUTOMATION_MANUAL
    mapping_confidence: str = "UNSUPPORTED"
    limitations: list[str] = field(default_factory=list)
    version: str = "1"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_control_intelligence_raw() -> dict[str, Any]:
    raw = load_json_cached("control-intelligence.json")
    if isinstance(raw, dict) and not raw.get("_error"):
        return raw
    return {"version": 0, "controls": {}, "_generated": False}


def load_mapping_audit_raw() -> dict[str, Any]:
    raw = load_json_cached("mapping-audit.json")
    if isinstance(raw, dict) and not raw.get("_error"):
        return raw
    return {"version": 0, "audits": {}}


def _best_confidence(confidences: list[str]) -> str:
    if not confidences:
        return "UNSUPPORTED"
    return sorted(confidences, key=lambda c: _CONF_RANK.get(c, 9))[0]


def _classify(confidences: list[str], *, has_dynamic: bool, has_static: bool) -> str:
    """Honest automation level from mapping confidences."""
    if not confidences and not has_dynamic and not has_static:
        return AUTOMATION_MANUAL
    best = _best_confidence(confidences)
    if best == "DIRECT":
        return AUTOMATION_AUTOMATED
    if best in ("PARTIAL", "INDIRECT"):
        return AUTOMATION_PARTIAL
    if best == "UNSUPPORTED" and (has_dynamic or has_static):
        return AUTOMATION_UNSUPPORTED
    return AUTOMATION_MANUAL


def _static_control_index() -> dict[str, list[tuple[str, str]]]:
    """control_id -> [(rule_id, mapping_confidence), ...] from static registry."""
    try:
        from security_coach.static.rules import list_rules
    except Exception:  # pragma: no cover
        return {}
    out: dict[str, list[tuple[str, str]]] = {}
    for rule in list_rules():
        conf = str(getattr(rule, "mapping_confidence", "PARTIAL") or "PARTIAL").upper()
        for cid in getattr(rule, "control_ids", ()) or ():
            key = str(cid).strip()
            if key.startswith("checklist."):
                norm = key
            elif key.startswith("wstg."):
                norm = key
            elif key.isdigit():
                norm = f"checklist.{key}"
            elif key.upper().startswith("WSTG-"):
                norm = f"wstg.{key.upper()}"
            else:
                norm = key
            out.setdefault(norm, []).append((rule.rule_id, conf))
    return out


def _dynamic_control_index() -> dict[str, list[tuple[str, str]]]:
    """control_id -> [(probe_id, confidence), ...] from check-map."""
    raw = load_check_map()
    checks = raw.get("checks") if isinstance(raw, dict) else {}
    if not isinstance(checks, dict):
        return {}
    out: dict[str, list[tuple[str, str]]] = {}
    for probe_id, meta in checks.items():
        if not isinstance(meta, dict):
            continue
        conf = str(meta.get("confidence") or "PARTIAL").upper()
        for cid in meta.get("checklist_ids") or []:
            out.setdefault(f"checklist.{int(cid)}", []).append((str(probe_id), conf))
        for wid in meta.get("wstg_ids") or []:
            out.setdefault(f"wstg.{str(wid).upper()}", []).append((str(probe_id), conf))
    return out


def _remediation_for_probes(probe_ids: list[str]) -> str:
    rem = load_remediation()
    items = rem.get("items") if isinstance(rem, dict) else {}
    if not isinstance(items, dict):
        return ""
    for pid in probe_ids:
        if pid in items:
            return pid
    return probe_ids[0] if probe_ids else ""


def _evidence_policy(automation: str, confidence: str) -> dict[str, Any]:
    return {
        "pass_requires": ["sufficient_positive_evidence", "fresh_or_verified"],
        "fail_requires": ["sufficient_negative_evidence"],
        "na_requires": ["justification", "reviewer_identity"],
        "blocked_distinct_from_error": True,
        "indirect_cannot_pass": True,
        "partial_cannot_pass_alone": confidence != "DIRECT",
        "missing_evidence_is_not_pass": True,
        "stale_evidence_is_not_current_pass": True,
        "automation_level": automation,
        "mapping_confidence": confidence,
        "acceptable_sources": {
            "PASS": ["dynamic_probe", "static_rule", "manual_note"]
            if automation == AUTOMATION_AUTOMATED
            else ["manual_note"]
            if automation == AUTOMATION_MANUAL
            else ["dynamic_probe", "static_rule", "manual_note"],
            "FAIL": ["dynamic_probe", "static_rule", "manual_note"],
            "MANUAL": ["manual_note"],
            "BLOCKED": ["probe_result", "manual_note"],
            "ERROR": ["probe_result"],
            "N/A": ["manual_note"],
        },
    }


def build_control_intelligence(*, persist_hint: bool = False) -> dict[str, Any]:
    """Build full intelligence map for all 206 controls from live catalogs + registries."""
    dyn = _dynamic_control_index()
    static = _static_control_index()
    controls: dict[str, dict[str, Any]] = {}

    for item in checklist_items():
        cid = int(item["id"])
        control_id = f"checklist.{cid}"
        drefs = dyn.get(control_id) or []
        srefs = static.get(control_id) or []
        confidences = [c for _, c in drefs] + [c for _, c in srefs]
        best = _best_confidence(confidences)
        level = _classify(confidences, has_dynamic=bool(drefs), has_static=bool(srefs))
        probe_ids = [p for p, _ in drefs]
        rule_ids = [r for r, _ in srefs]
        limitations: list[str] = []
        if level == AUTOMATION_AUTOMATED:
            limitations.append(
                "AUTOMATED means at least one DIRECT mapping can produce control-specific evidence; "
                "it does not mean the entire control intent is exhaustively tested."
            )
        elif level == AUTOMATION_PARTIAL:
            limitations.append(
                "Automation covers only part of this control; manual confirmation required for Pass."
            )
        elif level == AUTOMATION_UNSUPPORTED:
            limitations.append("Mapped checks are UNSUPPORTED and cannot establish Pass or Fail.")
        else:
            limitations.append("No validated automated assessment; use guided manual procedure.")
        if any(c == "INDIRECT" for c in confidences):
            limitations.append("INDIRECT evidence cannot independently establish Pass.")

        ci = ControlIntelligence(
            control_id=control_id,
            title=str(item.get("title") or f"Checklist #{cid}"),
            description=str(item.get("title") or ""),
            source_catalog="checklist-70",
            source_reference=str(cid),
            category=str(item.get("theme") or "general"),
            severity="medium",
            applicable_stacks=[],
            applicability_conditions=["unknown_until_stack_detected"],
            dynamic_check_references=sorted(set(probe_ids)),
            static_rule_references=sorted(set(rule_ids)),
            manual_procedure_reference=f"checklist.{cid}",
            evidence_requirements=_evidence_policy(level, best),
            remediation_reference=_remediation_for_probes(probe_ids),
            verification_requirements=[
                "Re-check after remediation with fresh evidence",
                "Do not treat stale evidence as current Pass",
            ],
            automation_level=level,
            mapping_confidence=best,
            limitations=limitations,
            version="1",
        )
        controls[control_id] = ci.to_dict()

    for case in wstg_cases():
        wid = str(case.get("id") or "").upper()
        control_id = f"wstg.{wid}"
        drefs = dyn.get(control_id) or []
        srefs = static.get(control_id) or []
        confidences = [c for _, c in drefs] + [c for _, c in srefs]
        best = _best_confidence(confidences)
        level = _classify(confidences, has_dynamic=bool(drefs), has_static=bool(srefs))
        probe_ids = [p for p, _ in drefs]
        rule_ids = [r for r, _ in srefs]
        limitations: list[str] = []
        if level == AUTOMATION_AUTOMATED:
            limitations.append(
                "OWASP WSTG cases are broad; DIRECT automation covers a slice, not the full case."
            )
        elif level == AUTOMATION_PARTIAL:
            limitations.append("Partial automation only; complete WSTG case requires manual review.")
        elif level == AUTOMATION_UNSUPPORTED:
            limitations.append("Mapped checks are UNSUPPORTED for this WSTG case.")
        else:
            limitations.append("Manual WSTG procedure required; no reliable automation yet.")
        if any(c == "INDIRECT" for c in confidences):
            limitations.append("INDIRECT evidence cannot independently establish Pass.")

        ci = ControlIntelligence(
            control_id=control_id,
            title=str(case.get("name") or case.get("title") or wid),
            description=str(case.get("name") or ""),
            source_catalog="wstg-136",
            source_reference=wid,
            category=str(case.get("category") or "INFO").upper(),
            severity="medium",
            applicable_stacks=[],
            applicability_conditions=["unknown_until_stack_detected"],
            dynamic_check_references=sorted(set(probe_ids)),
            static_rule_references=sorted(set(rule_ids)),
            manual_procedure_reference=f"wstg.{wid}",
            evidence_requirements=_evidence_policy(level, best),
            remediation_reference=_remediation_for_probes(probe_ids),
            verification_requirements=[
                "Re-test WSTG focus area after remediation",
                "Keep engine-specific evidence; do not overwrite provenance",
            ],
            automation_level=level,
            mapping_confidence=best,
            limitations=limitations,
            version="1",
        )
        controls[control_id] = ci.to_dict()

    levels = Counter(c["automation_level"] for c in controls.values())
    confs = Counter(c["mapping_confidence"] for c in controls.values())
    payload = {
        "version": 1,
        "total_controls": len(controls),
        "automation_breakdown": dict(levels),
        "mapping_confidence_breakdown": dict(confs),
        "note": (
            "Extension metadata — source checklist-70 / wstg-136 unchanged. "
            "AUTOMATED ≠ fully covered; counts are honesty metrics, not marketing."
        ),
        "controls": controls,
    }
    _ = persist_hint
    return payload


def _recompute_automation_breakdown(controls: dict[str, Any]) -> dict[str, int]:
    levels = Counter(
        str(c.get("automation_level") or "")
        for c in controls.values()
        if isinstance(c, dict)
    )
    return {
        "AUTOMATED": int(levels.get("AUTOMATED", 0)),
        "PARTIAL": int(levels.get("PARTIAL", 0)),
        "MANUAL": int(levels.get("MANUAL", 0)),
        "UNSUPPORTED": int(levels.get("UNSUPPORTED", 0)),
    }


def ensure_control_intelligence_file() -> dict[str, Any]:
    """Load file if present and complete; otherwise build from live data.

    Always refresh `automation_breakdown` from control rows so stale headers
    cannot disagree with honesty counts used by coverage/feasibility.
    """
    raw = load_control_intelligence_raw()
    controls = raw.get("controls") if isinstance(raw, dict) else None
    if isinstance(controls, dict) and len(controls) == 206:
        live = _recompute_automation_breakdown(controls)
        hdr = raw.get("automation_breakdown") if isinstance(raw.get("automation_breakdown"), dict) else {}
        if {k: int(hdr.get(k) or 0) for k in live} != live:
            refreshed = dict(raw)
            refreshed["automation_breakdown"] = live
            try:
                from pathlib import Path
                import json

                path = Path(__file__).resolve().parents[1] / "data" / "control-intelligence.json"
                path.write_text(
                    json.dumps(refreshed, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
                clear_catalog_cache()
            except OSError:
                pass
            return refreshed
        return raw
    built = build_control_intelligence()
    # Best-effort write next to bundled data for reproducibility
    try:
        from pathlib import Path
        import json

        path = Path(__file__).resolve().parents[1] / "data" / "control-intelligence.json"
        path.write_text(json.dumps(built, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        clear_catalog_cache()
    except OSError:
        pass
    return built


def get_control(control_id: str) -> dict[str, Any] | None:
    data = ensure_control_intelligence_file()
    controls = data.get("controls") or {}
    key = control_id.strip()
    if key in controls:
        return controls[key]
    if key.isdigit():
        return controls.get(f"checklist.{int(key)}")
    upper = key.upper()
    if upper.startswith("WSTG-"):
        return controls.get(f"wstg.{upper}")
    if key.lower().startswith("checklist."):
        return controls.get(f"checklist.{int(key.split('.', 1)[-1])}")
    if key.lower().startswith("wstg."):
        return controls.get(f"wstg.{key.split('.', 1)[-1].upper()}")
    return None


def automation_breakdown() -> dict[str, int]:
    """Honesty counts from control rows — never trust a stale summary header alone."""
    data = ensure_control_intelligence_file()
    controls = data.get("controls") or {}
    if isinstance(controls, dict) and controls:
        return _recompute_automation_breakdown(controls)
    return dict(data.get("automation_breakdown") or {})


def all_controls() -> list[dict[str, Any]]:
    data = ensure_control_intelligence_file()
    controls = data.get("controls") or {}
    return [controls[k] for k in sorted(controls.keys())]


def control_evidence_policy(control_id: str) -> dict[str, Any]:
    ctrl = get_control(control_id)
    if not ctrl:
        return {"ok": False, "error": "control_not_found", "control_id": control_id}
    return {
        "ok": True,
        "control_id": ctrl["control_id"],
        "automation_level": ctrl["automation_level"],
        "mapping_confidence": ctrl["mapping_confidence"],
        "policy": ctrl.get("evidence_requirements") or {},
        "limitations": ctrl.get("limitations") or [],
    }
