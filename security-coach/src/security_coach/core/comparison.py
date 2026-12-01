"""Compare two assessment runs without treating missing results as resolved."""

from __future__ import annotations

from typing import Any


_FAIL = frozenset({"Fail", "fail", "FAIL"})
_CLOSED = frozenset({"Pass", "N/A", "pass", "n/a", "NA", "na"})


def finding_identity(f: dict[str, Any]) -> str:
    """
    Stable finding key.

    Prefer evidence fingerprint (line-number resilient). Else ``rule_id``/``check_id``
    plus ``file_path`` when present.
    """
    ev = f.get("evidence") or {}
    if isinstance(ev, dict) and ev.get("fingerprint"):
        return str(ev["fingerprint"])
    rule = (
        f.get("rule_id")
        or f.get("check_id")
        or f.get("legacy_check_id")
        or ""
    )
    path = f.get("file_path")
    if not path and isinstance(ev, dict):
        path = ev.get("path") or ev.get("file_path") or ev.get("file")
    if not path:
        path = ""
    rule_s = str(rule).strip()
    path_s = str(path).strip()
    if path_s:
        return f"{rule_s}|{path_s}"
    return rule_s


def _findings_list(assessment: dict[str, Any]) -> list[dict[str, Any]]:
    """Prefer Phase-1 canonical findings when present; else legacy findings list."""
    meta = assessment.get("meta") or {}
    canonical = meta.get("canonical_findings")
    if isinstance(canonical, list) and canonical:
        return [x for x in canonical if isinstance(x, dict)]
    top = assessment.get("findings")
    if isinstance(top, list) and top:
        return [x for x in top if isinstance(x, dict)]
    return []


def _status(f: dict[str, Any]) -> str:
    """Normalize status from legacy ``status`` or canonical ``legacy_status``."""
    raw = f.get("status")
    if raw is None or raw == "":
        raw = f.get("legacy_status")
    if raw is None or raw == "":
        # Explicit resolution markers without a status field
        if f.get("resolved") is True or str(f.get("resolution_status") or "").lower() in {
            "resolved",
            "fixed",
            "closed",
        }:
            return "Pass"
        return ""
    return str(raw)


def _is_fail(status: str) -> bool:
    return status in _FAIL or status.lower() == "fail"


def _is_closed(status: str) -> bool:
    if status in _CLOSED:
        return True
    return status.lower() in {"pass", "n/a", "na"}


def _explicitly_resolved(f: dict[str, Any]) -> bool:
    if f.get("resolved") is True:
        return True
    marker = str(f.get("resolution_status") or f.get("resolution") or "").strip().lower()
    return marker in {"resolved", "fixed", "closed", "pass", "n/a", "na"}


def _severity(f: dict[str, Any]) -> str:
    return str(f.get("severity") or "").lower()


def _confidence(f: dict[str, Any]) -> str:
    raw = f.get("confidence")
    if raw is None or raw == "":
        ev = f.get("evidence") or {}
        if isinstance(ev, dict):
            raw = ev.get("confidence") or ev.get("mapping_confidence")
    if raw is None or raw == "":
        return ""
    return str(raw).upper()


def _evidence_fingerprint(f: dict[str, Any]) -> str:
    if "evidence_ids" in f:
        return ",".join(sorted(str(x) for x in (f.get("evidence_ids") or [])))
    ev = f.get("evidence")
    if isinstance(ev, dict):
        try:
            return str(sorted((str(k), str(v)) for k, v in ev.items()))[:500]
        except Exception:
            return str(ev)[:500]
    return str(ev or "")[:500]


def _index(findings: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for f in findings:
        key = finding_identity(f)
        if not key:
            continue
        out[key] = f
    return out


def _control_status_map(assessment: dict[str, Any]) -> dict[str, str]:
    cm = ((assessment.get("meta") or {}).get("coverage_matrix")) or {}
    if not isinstance(cm, dict):
        return {}
    out: dict[str, str] = {}
    for bucket, prefix in (("checklist_70", "checklist."), ("wstg_136", "wstg.")):
        items = ((cm.get(bucket) or {}).get("items") or []) if isinstance(cm.get(bucket), dict) else []
        for item in items:
            if not isinstance(item, dict):
                continue
            cid = item.get("catalog_id")
            if cid is None:
                continue
            out[f"{prefix}{cid}"] = str(item.get("status") or "")
    return out


def compare_assessments(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """
    Diff two assessment dicts (legacy ``Assessment.to_dict()`` or Phase-1 shape).

    Critical rule: a finding key missing from ``current`` is **never** resolved.
    It is recorded under ``absent_not_resolved``. Resolution requires the same key
    present in ``current`` as Pass/N/A (after baseline Fail), or an explicit
    resolution marker on the current finding.
    """
    baseline = baseline or {}
    current = current or {}
    base = _index(_findings_list(baseline))
    cur = _index(_findings_list(current))

    new_findings: list[dict[str, Any]] = []
    resolved_findings: list[dict[str, Any]] = []
    persistent_findings: list[dict[str, Any]] = []
    reopened_findings: list[dict[str, Any]] = []
    changed_severity: list[dict[str, Any]] = []
    changed_confidence: list[dict[str, Any]] = []
    changed_evidence: list[dict[str, Any]] = []
    absent_not_resolved: list[dict[str, Any]] = []

    for key, cf in cur.items():
        bf = base.get(key)
        cs = _status(cf)

        if bf is None:
            if _is_fail(cs):
                new_findings.append({"id": key, "finding": cf})
            continue

        bs = _status(bf)

        if _is_fail(bs) and _is_fail(cs):
            persistent_findings.append({"id": key, "baseline": bf, "current": cf})
        elif _is_closed(bs) and _is_fail(cs):
            reopened_findings.append({"id": key, "baseline": bf, "current": cf})
        elif _is_fail(bs) and (_is_closed(cs) or _explicitly_resolved(cf)):
            resolved_findings.append({"id": key, "baseline": bf, "current": cf})

        if _severity(bf) != _severity(cf):
            changed_severity.append(
                {"id": key, "from": _severity(bf), "to": _severity(cf), "baseline": bf, "current": cf}
            )

        bc, cc = _confidence(bf), _confidence(cf)
        if bc and cc and bc != cc:
            changed_confidence.append(
                {"id": key, "from": bc, "to": cc, "baseline": bf, "current": cf}
            )

        if _evidence_fingerprint(bf) != _evidence_fingerprint(cf):
            changed_evidence.append({"id": key, "baseline": bf, "current": cf})

    for key, bf in base.items():
        if key not in cur:
            # CRITICAL: absence ≠ resolution
            absent_not_resolved.append({"id": key, "finding": bf})

    base_ctrl = _control_status_map(baseline)
    cur_ctrl = _control_status_map(current)
    changed_control_status: list[dict[str, Any]] = []
    for cid, st in cur_ctrl.items():
        if cid in base_ctrl and base_ctrl[cid] != st:
            changed_control_status.append(
                {"control_id": cid, "from": base_ctrl[cid], "to": st}
            )

    return {
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "persistent_findings": persistent_findings,
        "reopened_findings": reopened_findings,
        "changed_severity": changed_severity,
        "changed_confidence": changed_confidence,
        "changed_evidence": changed_evidence,
        "changed_control_status": changed_control_status,
        "absent_not_resolved": absent_not_resolved,
        "summary": {
            "new": len(new_findings),
            "resolved": len(resolved_findings),
            "persistent": len(persistent_findings),
            "reopened": len(reopened_findings),
            "changed_severity": len(changed_severity),
            "changed_confidence": len(changed_confidence),
            "changed_evidence": len(changed_evidence),
            "changed_control_status": len(changed_control_status),
            "absent_not_resolved": len(absent_not_resolved),
        },
    }


def status_delta_by_check_id(
    baseline_findings: list[Any],
    current_findings: list[Any],
) -> list[dict[str, Any]]:
    """Legacy CLI check_id status map diff (Phase 21 shared helper)."""
    def _status_map(findings: list[Any]) -> dict[str, str | None]:
        out: dict[str, str | None] = {}
        for f in findings:
            if isinstance(f, dict):
                cid = str(f.get("check_id") or "")
                st = f.get("status")
                out[cid] = str(st) if st is not None else None
            else:
                cid = str(getattr(f, "check_id", "") or "")
                st = getattr(f, "status", None)
                val = getattr(st, "value", st)
                out[cid] = str(val) if val is not None else None
        return {k: v for k, v in out.items() if k}

    map_a = _status_map(baseline_findings)
    map_b = _status_map(current_findings)
    changed: list[dict[str, Any]] = []
    for k in sorted(set(map_a) | set(map_b)):
        sa, sb = map_a.get(k), map_b.get(k)
        if sa != sb:
            changed.append({"check_id": k, "from": sa, "to": sb})
    return changed


def build_unified_comparison(
    baseline: dict[str, Any],
    current: dict[str, Any],
    *,
    assessment_a: str | None = None,
    assessment_b: str | None = None,
    risk_a: int = 0,
    risk_b: int = 0,
) -> dict[str, Any]:
    """Rich core diff + legacy status-delta fields for CLI/MCP parity."""
    rich = compare_assessments(baseline, current)
    changed = status_delta_by_check_id(
        _findings_list(baseline),
        _findings_list(current),
    )
    return {
        "ok": True,
        "assessment_a": assessment_a,
        "assessment_b": assessment_b,
        "risk_delta": int(risk_b or 0) - int(risk_a or 0),
        "changed_count": len(changed),
        "changed": changed,
        "comparison": rich,
        "summary": rich.get("summary"),
    }
