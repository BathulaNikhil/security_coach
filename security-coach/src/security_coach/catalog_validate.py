"""Validate 206 catalog integrity, check-map hygiene, remediations, mapping confidence."""

from __future__ import annotations

from typing import Any

from .catalog import checklist_items, clear_catalog_cache, load_check_map, load_remediation, wstg_cases
from .checks.base import all_checks

_VALID_CONFIDENCE = frozenset({"DIRECT", "PARTIAL", "INDIRECT", "UNSUPPORTED"})
_VALID_STRATEGY = frozenset(
    {
        "AUTOMATED_DYNAMIC",
        "AUTOMATED_STATIC",
        "AUTOMATED_BOTH",
        "MANUAL",
        "NOT_APPLICABLE",
        "HYBRID",
    }
)


def _probe_ids() -> set[str]:
    ids: set[str] = set()
    for c in all_checks():
        spec = getattr(c, "spec", None)
        cid = getattr(spec, "check_id", None) or getattr(c, "check_id", None)
        if cid:
            ids.add(str(cid))
    return ids


def _confidence_counts(checks: dict[str, Any]) -> dict[str, int]:
    out = {k: 0 for k in ("DIRECT", "PARTIAL", "INDIRECT", "UNSUPPORTED", "MISSING")}
    for meta in checks.values():
        if not isinstance(meta, dict):
            out["MISSING"] += 1
            continue
        conf = str(meta.get("confidence") or "").upper()
        if conf in out:
            out[conf] += 1
        else:
            out["MISSING"] += 1
    return out


def validate_catalogs() -> dict[str, Any]:
    clear_catalog_cache()
    c70 = checklist_items()
    w136 = wstg_cases()
    errors: list[str] = []
    warnings: list[str] = []

    if len(c70) != 70:
        errors.append(f"checklist-70 expected 70 items, got {len(c70)}")
    if len(w136) != 136:
        errors.append(f"wstg-136 expected 136 cases, got {len(w136)}")

    c_ids = [int(x.get("id")) for x in c70 if x.get("id") is not None]
    if len(c_ids) != len(set(c_ids)):
        errors.append("duplicate checklist ids")
    w_id_set = {str(x.get("id") or "").upper() for x in w136}
    if len(w136) != len(w_id_set):
        errors.append("duplicate WSTG ids")
    for wid in w_id_set:
        if wid and not wid.startswith("WSTG-"):
            warnings.append(f"non-standard WSTG id shape: {wid}")

    probes = _probe_ids()
    cmap = load_check_map()
    checks = (cmap.get("checks") if isinstance(cmap, dict) else None) or {}
    mapped_probes = 0
    bad_refs = 0
    missing_confidence = 0
    missing_evidence_req = 0

    if isinstance(checks, dict):
        for pid, meta in checks.items():
            mapped_probes += 1
            if pid not in probes:
                errors.append(f"check-map references unknown probe: {pid}")
                bad_refs += 1
            if not isinstance(meta, dict):
                errors.append(f"check-map {pid} meta must be object")
                continue
            conf = str(meta.get("confidence") or "").upper()
            if conf not in _VALID_CONFIDENCE:
                errors.append(f"check-map {pid} missing/invalid confidence")
                missing_confidence += 1
            evid = str(meta.get("evidence_required") or "").strip()
            if not evid:
                errors.append(f"check-map {pid} missing evidence_required")
                missing_evidence_req += 1
            strategy = str(meta.get("strategy") or "").upper()
            if strategy and strategy not in _VALID_STRATEGY:
                warnings.append(f"check-map {pid} unusual strategy: {strategy}")
            for cid in meta.get("checklist_ids") or []:
                if int(cid) not in c_ids:
                    errors.append(f"check-map {pid} → unknown checklist {cid}")
                    bad_refs += 1
            for wid in meta.get("wstg_ids") or []:
                if str(wid).upper() not in w_id_set:
                    errors.append(f"check-map {pid} → unknown wstg {wid}")
                    bad_refs += 1
    else:
        errors.append("check-map.checks must be an object")

    rem = load_remediation()
    rem_items = rem.get("items") if isinstance(rem, dict) else None
    rem_count = 0
    missing_remediation: list[str] = []
    if isinstance(rem_items, dict):
        rem_count = len(rem_items)
        for rid in rem_items:
            if rid not in probes and not str(rid).startswith("manual."):
                warnings.append(f"remediation id not a registered probe: {rid}")
        for pid in sorted(probes):
            if pid not in rem_items:
                missing_remediation.append(pid)
                errors.append(f"missing remediation for probe: {pid}")
    elif isinstance(rem_items, list):
        rem_count = len(rem_items)
        errors.append("remediation.items should be an object keyed by probe id")
    else:
        errors.append("remediation catalog missing items")

    conf_counts = _confidence_counts(checks if isinstance(checks, dict) else {})

    return {
        "ok": not errors,
        "checklist_70": len(c70),
        "wstg_136": len(w136),
        "total_206": len(c70) + len(w136),
        "validated_controls": len(c70) + len(w136) if not errors else 0,
        "probes": len(probes),
        "check_map_entries": mapped_probes,
        "remediation_entries": rem_count,
        "missing_remediations": missing_remediation,
        "missing_remediation_count": len(missing_remediation),
        "confidence_counts": conf_counts,
        "errors": errors,
        "warnings": warnings[:40],
        "bad_refs": bad_refs,
        "missing_confidence": missing_confidence,
        "missing_evidence_required": missing_evidence_req,
    }
