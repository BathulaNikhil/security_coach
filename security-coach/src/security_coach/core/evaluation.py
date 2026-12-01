"""Control-status evaluation from probe results + mapping confidence metadata."""

from __future__ import annotations

from typing import Any

from security_coach.models import Status

CONFIDENCE_DIRECT = "DIRECT"
CONFIDENCE_PARTIAL = "PARTIAL"
CONFIDENCE_INDIRECT = "INDIRECT"
CONFIDENCE_UNSUPPORTED = "UNSUPPORTED"

_VALID_CONFIDENCE = frozenset(
    {
        CONFIDENCE_DIRECT,
        CONFIDENCE_PARTIAL,
        CONFIDENCE_INDIRECT,
        CONFIDENCE_UNSUPPORTED,
    }
)

_RANK = {
    CONFIDENCE_DIRECT: 0,
    CONFIDENCE_PARTIAL: 1,
    CONFIDENCE_INDIRECT: 2,
    CONFIDENCE_UNSUPPORTED: 3,
}


def _as_status(value: Any) -> Status | None:
    if value is None:
        return None
    if isinstance(value, Status):
        return value
    text = str(value).strip()
    for s in Status:
        if s.value.lower() == text.lower() or s.name.lower() == text.lower():
            return s
    # Common shorthand from probe helpers
    aliases = {
        "pass": Status.PASS,
        "fail": Status.FAIL,
        "ok": Status.PASS,
        "weak": Status.FAIL,
        "na": Status.NA,
        "n/a": Status.NA,
        "manual": Status.MANUAL,
        "blocked": Status.BLOCKED,
        "error": Status.ERROR,
    }
    return aliases.get(text.lower())


def _normalize_confidence(raw: Any) -> str:
    conf = str(raw or CONFIDENCE_PARTIAL).strip().upper()
    return conf if conf in _VALID_CONFIDENCE else CONFIDENCE_PARTIAL


def _probe_id(probe: dict[str, Any]) -> str:
    return str(probe.get("probe_id") or probe.get("check_id") or probe.get("id") or "")


def _confidence_for_probe(probe: dict[str, Any], mapping_meta: dict[str, Any]) -> str:
    pid = _probe_id(probe)
    per = mapping_meta.get("probes") if isinstance(mapping_meta.get("probes"), dict) else {}
    if pid and isinstance(per.get(pid), dict) and per[pid].get("confidence"):
        return _normalize_confidence(per[pid].get("confidence"))
    if pid and per.get(pid) and not isinstance(per.get(pid), dict):
        return _normalize_confidence(per.get(pid))
    if probe.get("confidence"):
        return _normalize_confidence(probe.get("confidence"))
    if mapping_meta.get("confidence"):
        return _normalize_confidence(mapping_meta.get("confidence"))
    return CONFIDENCE_PARTIAL


def _evidence_ids(probe: dict[str, Any]) -> frozenset[str]:
    raw = probe.get("evidence_ids")
    if isinstance(raw, list):
        return frozenset(str(x) for x in raw if x is not None and str(x) != "")
    if isinstance(raw, (set, frozenset, tuple)):
        return frozenset(str(x) for x in raw if x is not None and str(x) != "")
    return frozenset()


def _has_evidence(probe: dict[str, Any]) -> bool:
    if _evidence_ids(probe):
        return True
    if probe.get("has_evidence") is True:
        return True
    ev = probe.get("evidence")
    if isinstance(ev, dict) and ev:
        return True
    if isinstance(ev, str) and ev.strip():
        return True
    detail = probe.get("detail") or probe.get("summary")
    return bool(detail and str(detail).strip())


def _best_confidence(confidences: list[str]) -> str:
    if not confidences:
        return CONFIDENCE_UNSUPPORTED
    return sorted(confidences, key=lambda c: _RANK.get(c, 9))[0]


def _can_independently_pass(confidence: str, *, sufficient_evidence: bool) -> bool:
    """
    Mapping confidence gates for independent Pass:

    - DIRECT can contribute / independently PASS
    - PARTIAL cannot independently PASS unless policy flag sufficient_evidence
    - INDIRECT never independent PASS
    - UNSUPPORTED never PASS (or FAIL) for the mapped control
    """
    if confidence == CONFIDENCE_DIRECT:
        return True
    if confidence == CONFIDENCE_PARTIAL:
        return bool(sufficient_evidence)
    return False


def _independent_evidence_ok(probes: list[dict[str, Any]]) -> tuple[bool, str]:
    """
    Multiple contributing probes must each bring distinct evidence.

    A single probe only needs non-empty evidence. Two or more must not share
    identical evidence_id sets (and each must have evidence).
    """
    if not probes:
        return False, "no contributing probes"
    for p in probes:
        if not _has_evidence(p):
            return False, f"probe {_probe_id(p) or '<unknown>'} lacks evidence"

    if len(probes) == 1:
        return True, "single probe with evidence"

    seen: list[frozenset[str]] = []
    synthetic = 0
    for p in probes:
        ids = _evidence_ids(p)
        if not ids:
            # has_evidence via detail/dict but no ids — treat each as unique synthetic slot
            synthetic += 1
            continue
        for prior in seen:
            if ids == prior:
                return (
                    False,
                    "multiple probes reuse the same evidence_ids; independent evidence required",
                )
            if ids and prior and (ids <= prior or prior <= ids):
                return (
                    False,
                    "probe evidence_ids are nested/shared; independent evidence required",
                )
        seen.append(ids)

    if not seen and synthetic == len(probes):
        # All claimed has_evidence without ids — accept as independent observations
        return True, "multiple probes with non-id evidence"
    return True, "independent evidence present"


def evaluate_control_status(
    probe_results: list[dict[str, Any]],
    mapping_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Roll probe outcomes into a control-level status using mapping confidence rules.

    Parameters
    ----------
    probe_results:
        List of probe dicts. Recognized keys: probe_id/check_id, status,
        evidence_ids, evidence, has_evidence, confidence, detail.
    mapping_meta:
        Optional mapping policy:
        - confidence: default DIRECT|PARTIAL|INDIRECT|UNSUPPORTED
        - probes: {probe_id: {confidence: ...} | "DIRECT"}
        - sufficient_evidence: bool — when True, PARTIAL may independently PASS
        - require_all_pass: bool — all eligible probes must PASS (default False:
          any eligible independent PASS can close if no FAIL)

    Returns
    -------
    dict with status, reason, mapping_confidence, contributing_probes, pass_eligible, …
    """
    meta = mapping_meta or {}
    sufficient_evidence = bool(meta.get("sufficient_evidence"))
    require_all_pass = bool(meta.get("require_all_pass"))

    normalized: list[dict[str, Any]] = []
    for raw in probe_results or []:
        if not isinstance(raw, dict):
            continue
        status = _as_status(raw.get("status"))
        conf = _confidence_for_probe(raw, meta)
        normalized.append(
            {
                **raw,
                "probe_id": _probe_id(raw),
                "_status": status,
                "_confidence": conf,
            }
        )

    confidences = [p["_confidence"] for p in normalized]
    best = _best_confidence(confidences) if confidences else _normalize_confidence(meta.get("confidence"))

    base = {
        "mapping_confidence": best,
        "sufficient_evidence": sufficient_evidence,
        "probe_count": len(normalized),
        "contributing_probes": [],
        "pass_eligible": False,
        "independent_evidence": False,
    }

    if not normalized:
        return {
            **base,
            "status": Status.MANUAL.value,
            "reason": "no probe results for control",
        }

    # UNSUPPORTED never PASS or FAIL for the mapped control — exclude from those paths.
    actionable = [p for p in normalized if p["_confidence"] != CONFIDENCE_UNSUPPORTED]
    unsupported_only = not actionable

    if unsupported_only:
        return {
            **base,
            "status": Status.MANUAL.value,
            "reason": "UNSUPPORTED mapping cannot PASS or FAIL the control",
            "contributing_probes": [_probe_id(p) for p in normalized],
            "pass_eligible": False,
        }

    # FAIL from actionable (non-UNSUPPORTED) probes can surface as control FAIL.
    fails = [p for p in actionable if p["_status"] == Status.FAIL]
    if fails:
        with_ev = [p for p in fails if _has_evidence(p)]
        chosen = with_ev or fails
        return {
            **base,
            "status": Status.FAIL.value,
            "reason": "actionable probe reported Fail",
            "contributing_probes": [_probe_id(p) for p in chosen],
            "pass_eligible": False,
            "independent_evidence": all(_has_evidence(p) for p in chosen),
        }

    errors = [p for p in actionable if p["_status"] == Status.ERROR]
    if errors and not any(p["_status"] == Status.PASS for p in actionable):
        return {
            **base,
            "status": Status.ERROR.value,
            "reason": "probe error without Pass signal",
            "contributing_probes": [_probe_id(p) for p in errors],
        }

    blocked = [p for p in actionable if p["_status"] == Status.BLOCKED]
    if blocked and not any(p["_status"] == Status.PASS for p in actionable):
        return {
            **base,
            "status": Status.BLOCKED.value,
            "reason": "probe blocked without Pass signal",
            "contributing_probes": [_probe_id(p) for p in blocked],
        }

    # Pass candidates: status PASS + mapping allows independent pass + evidence present
    pass_candidates: list[dict[str, Any]] = []
    for p in actionable:
        if p["_status"] != Status.PASS:
            continue
        if not _can_independently_pass(p["_confidence"], sufficient_evidence=sufficient_evidence):
            continue
        if not _has_evidence(p):
            continue
        pass_candidates.append(p)

    base["pass_eligible"] = bool(pass_candidates)

    if pass_candidates:
        if require_all_pass:
            eligible_probes = [
                p
                for p in actionable
                if _can_independently_pass(p["_confidence"], sufficient_evidence=sufficient_evidence)
            ]
            if len(pass_candidates) < len(eligible_probes):
                return {
                    **base,
                    "status": Status.MANUAL.value,
                    "reason": "require_all_pass: not all eligible probes passed with evidence",
                    "contributing_probes": [_probe_id(p) for p in pass_candidates],
                }

        ok, ev_reason = _independent_evidence_ok(pass_candidates)
        base["independent_evidence"] = ok
        if not ok:
            return {
                **base,
                "status": Status.MANUAL.value,
                "reason": ev_reason,
                "contributing_probes": [_probe_id(p) for p in pass_candidates],
            }

        # DIRECT (or PARTIAL with sufficient_evidence) + independent evidence → PASS
        return {
            **base,
            "status": Status.PASS.value,
            "reason": "eligible probe(s) passed with independent evidence",
            "contributing_probes": [_probe_id(p) for p in pass_candidates],
            "pass_eligible": True,
            "independent_evidence": True,
        }

    # PASS signals that cannot independently close the control (PARTIAL/INDIRECT)
    weak_passes = [
        p
        for p in actionable
        if p["_status"] == Status.PASS
        and not _can_independently_pass(p["_confidence"], sufficient_evidence=sufficient_evidence)
    ]
    if weak_passes:
        confs = {p["_confidence"] for p in weak_passes}
        if CONFIDENCE_INDIRECT in confs and confs <= {CONFIDENCE_INDIRECT}:
            reason = "INDIRECT mapping never independently PASS"
        elif CONFIDENCE_PARTIAL in confs:
            reason = "PARTIAL cannot independently PASS unless sufficient_evidence policy is set"
        else:
            reason = "probe Pass is not independently eligible for control Pass"
        return {
            **base,
            "status": Status.MANUAL.value,
            "reason": reason,
            "contributing_probes": [_probe_id(p) for p in weak_passes],
            "pass_eligible": False,
        }

    # All N/A among actionable
    if actionable and all(p["_status"] == Status.NA for p in actionable):
        return {
            **base,
            "status": Status.NA.value,
            "reason": "all actionable probes are N/A",
            "contributing_probes": [_probe_id(p) for p in actionable],
        }

    if any(p["_status"] == Status.MANUAL for p in actionable):
        return {
            **base,
            "status": Status.MANUAL.value,
            "reason": "awaiting manual confirmation",
            "contributing_probes": [
                _probe_id(p) for p in actionable if p["_status"] == Status.MANUAL
            ],
        }

    return {
        **base,
        "status": Status.MANUAL.value,
        "reason": "insufficient eligible evidence to close control",
        "contributing_probes": [_probe_id(p) for p in actionable],
    }
