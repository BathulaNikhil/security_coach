"""Phase 18 — scenario evidence comparison outcomes (distinct from PASS/FAIL)."""

from __future__ import annotations

from typing import Any

UNCHANGED = "UNCHANGED"
FIXED = "FIXED"
REGRESSED = "REGRESSED"
CHANGED = "CHANGED"
INCONCLUSIVE = "INCONCLUSIVE"
NOT_COMPARABLE = "NOT_COMPARABLE"

# Replay eligibility
REPLAYABLE = "REPLAYABLE"
REPLAYABLE_WITH_CONFIGURATION = "REPLAYABLE_WITH_CONFIGURATION"
MANUAL_ONLY = "MANUAL_ONLY"
BLOCKED = "BLOCKED"
EXPIRED = "EXPIRED"
UNSUPPORTED = "UNSUPPORTED"


def _status_name(value: Any) -> str:
    if value is None:
        return ""
    return str(getattr(value, "value", value) or "")


def normalize_evidence_slice(evidence: dict[str, Any] | None) -> dict[str, Any]:
    """Stable security-relevant slice — drops volatile / secret fields."""
    ev = evidence if isinstance(evidence, dict) else {}
    drop = {
        "timestamp",
        "raw_body",
        "body",
        "set_cookie",
        "cookie",
        "authorization",
        "token",
        "password",
        "pinned_ip",
        "request_id",
    }
    out: dict[str, Any] = {}
    for k, v in ev.items():
        lk = str(k).lower()
        if lk in drop or any(s in lk for s in ("secret", "password", "token", "cookie")):
            continue
        if k in {
            "fingerprint",
            "scenario_id",
            "family",
            "policy_fingerprint",
            "sql_signatures",
            "status",
            "http_status",
            "marker",
            "marker_contexts",
            "angle_contexts",
            "flows",
            "sinks",
            "sources",
            "storage_keys",
            "sensitive_key_names",
            "postmessage",
            "csp_header_present",
            "meta_csp_present",
            "sourcemap_refs",
            "backend",
            "assessment_fingerprint",
            "counts",
            "limitation",
            "limitations",
            "confidence",
            "websocket_urls",
            "service_workers",
            "wasm_modules",
        }:
            out[k] = v
        elif k in {"gate", "error", "detail"} and isinstance(v, (str, int, bool)):
            out[k] = v
    return out


def compare_scenario_evidence(
    *,
    original_status: str,
    original_evidence: dict[str, Any] | None,
    replay_status: str | None,
    replay_evidence: dict[str, Any] | None,
    check_ran: bool,
    eligibility: str,
    identity_mismatch: bool = False,
    capability_mismatch: bool = False,
) -> dict[str, Any]:
    """Compare original vs replay scenario evidence for security meaning."""
    limitations: list[str] = []
    if eligibility in {BLOCKED, EXPIRED, UNSUPPORTED, MANUAL_ONLY}:
        return {
            "outcome": NOT_COMPARABLE if eligibility != BLOCKED else INCONCLUSIVE,
            "eligibility": eligibility,
            "confidence": "HIGH",
            "explanation": f"Replay not comparable — eligibility={eligibility}",
            "limitations": [f"eligibility:{eligibility}"],
            "original_slice": normalize_evidence_slice(original_evidence),
            "replay_slice": normalize_evidence_slice(replay_evidence),
        }
    if identity_mismatch or capability_mismatch:
        return {
            "outcome": NOT_COMPARABLE,
            "eligibility": eligibility,
            "confidence": "HIGH",
            "explanation": "Authentication identity or browser capability mismatch",
            "limitations": limitations
            + (["identity_mismatch"] if identity_mismatch else [])
            + (["capability_mismatch"] if capability_mismatch else []),
            "original_slice": normalize_evidence_slice(original_evidence),
            "replay_slice": normalize_evidence_slice(replay_evidence),
        }
    if not check_ran or replay_status is None:
        return {
            "outcome": INCONCLUSIVE,
            "eligibility": eligibility,
            "confidence": "HIGH",
            "explanation": "Replay did not run — missing finding is never FIXED",
            "limitations": limitations + ["absent_not_resolved", "check_did_not_run"],
            "original_slice": normalize_evidence_slice(original_evidence),
            "replay_slice": {},
        }

    o_st = _status_name(original_status).lower()
    r_st = _status_name(replay_status).lower()
    o_slice = normalize_evidence_slice(original_evidence)
    r_slice = normalize_evidence_slice(replay_evidence)

    # Blocked/error replay
    if r_st in {"blocked", "error"}:
        return {
            "outcome": INCONCLUSIVE,
            "eligibility": eligibility,
            "confidence": "HIGH",
            "explanation": f"Replay returned {r_st} — not proof of fix",
            "limitations": limitations + [f"replay_status:{r_st}"],
            "original_slice": o_slice,
            "replay_slice": r_slice,
        }

    # Security transitions — N/A / missing endpoint is never FIXED by itself
    if o_st == "fail" and r_st == "pass":
        return {
            "outcome": FIXED,
            "eligibility": eligibility,
            "confidence": "MEDIUM",
            "explanation": "Original Fail no longer observed under comparable replay (PASS)",
            "limitations": limitations
            + ["Confirm same locus/scenario; endpoint disappearance alone is insufficient"],
            "original_slice": o_slice,
            "replay_slice": r_slice,
        }
    if o_st == "fail" and r_st in {"n/a", "na"}:
        return {
            "outcome": INCONCLUSIVE,
            "eligibility": eligibility,
            "confidence": "HIGH",
            "explanation": "Fail became N/A — not proof of fix (surface may have changed)",
            "limitations": limitations + ["na_not_fixed"],
            "original_slice": o_slice,
            "replay_slice": r_slice,
        }
    if o_st == "pass" and r_st == "fail":
        return {
            "outcome": REGRESSED,
            "eligibility": eligibility,
            "confidence": "HIGH",
            "explanation": "Previously passing scenario now fails",
            "limitations": limitations,
            "original_slice": o_slice,
            "replay_slice": r_slice,
        }
    if o_st == r_st:
        # Same status — check whether security-relevant evidence materially differs
        o_fp = o_slice.get("fingerprint") or o_slice.get("assessment_fingerprint")
        r_fp = r_slice.get("fingerprint") or r_slice.get("assessment_fingerprint")
        if o_fp and r_fp and o_fp == r_fp:
            return {
                "outcome": UNCHANGED,
                "eligibility": eligibility,
                "confidence": "MEDIUM",
                "explanation": "Status and primary fingerprint unchanged",
                "limitations": limitations,
                "original_slice": o_slice,
                "replay_slice": r_slice,
            }
        # Same status different fp — may be noise
        if o_st == "fail":
            return {
                "outcome": UNCHANGED,
                "eligibility": eligibility,
                "confidence": "MEDIUM",
                "explanation": "Fail still present (fingerprint may differ without security meaning)",
                "limitations": limitations + ["fingerprint_drift"],
                "original_slice": o_slice,
                "replay_slice": r_slice,
            }
        return {
            "outcome": CHANGED if o_fp != r_fp else UNCHANGED,
            "eligibility": eligibility,
            "confidence": "LOW",
            "explanation": "Status equivalent; fingerprint drift without clear security meaning"
            if o_fp != r_fp
            else "Status unchanged",
            "limitations": limitations,
            "original_slice": o_slice,
            "replay_slice": r_slice,
        }

    if r_st == "manual" or o_st == "manual":
        return {
            "outcome": INCONCLUSIVE,
            "eligibility": eligibility,
            "confidence": "LOW",
            "explanation": "Manual/inconclusive status on original or replay",
            "limitations": limitations,
            "original_slice": o_slice,
            "replay_slice": r_slice,
        }

    return {
        "outcome": CHANGED,
        "eligibility": eligibility,
        "confidence": "LOW",
        "explanation": f"Status changed {o_st!r} → {r_st!r} without established security conclusion",
        "limitations": limitations,
        "original_slice": o_slice,
        "replay_slice": r_slice,
    }
