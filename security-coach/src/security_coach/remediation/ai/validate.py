"""Validate structured AI/template remediation proposals as untrusted input."""

from __future__ import annotations

from typing import Any

from security_coach.remediation.ai.context import sanitize_text


_REQUIRED = ("summary", "recommended_fix", "limitations")


def validate_ai_proposal(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {"ok": False, "error": "proposal_not_object", "proposal": None}
    missing = [k for k in _REQUIRED if not str(payload.get(k) or "").strip()]
    if missing:
        return {"ok": False, "error": "missing_fields", "detail": missing, "proposal": None}

    files = payload.get("affected_files") or []
    if files and not isinstance(files, list):
        return {"ok": False, "error": "affected_files_not_list", "proposal": None}
    for f in files:
        if not isinstance(f, str) or f.startswith("/") or ".." in f.replace("\\", "/"):
            return {"ok": False, "error": "unsafe_affected_path", "detail": f, "proposal": None}

    claims = payload.get("security_claims") or []
    if claims and not isinstance(claims, list):
        return {"ok": False, "error": "security_claims_not_list", "proposal": None}
    banned = ("fully secured", "guaranteed fix", "exploit payload", "zero-day")
    for c in claims:
        low = str(c).lower()
        if any(b in low for b in banned):
            return {"ok": False, "error": "unsupported_security_claim", "detail": c, "proposal": None}

    clean = {
        "summary": sanitize_text(payload.get("summary"), limit=500),
        "recommended_fix": sanitize_text(payload.get("recommended_fix"), limit=1200),
        "alternative_fixes": [
            sanitize_text(x, limit=400) for x in (payload.get("alternative_fixes") or [])[:5]
        ],
        "affected_files": list(files)[:20],
        "patch_unified_diff": None,  # diffs must go through patch safety separately
        "limitations": sanitize_text(payload.get("limitations"), limit=800),
        "developer_decisions": [
            sanitize_text(x, limit=240) for x in (payload.get("developer_decisions") or [])[:10]
        ],
        "security_claims": [sanitize_text(c, limit=200) for c in claims[:10]],
        "provider": sanitize_text(payload.get("provider") or "unknown", limit=80),
    }
    raw_diff = payload.get("patch_unified_diff")
    if raw_diff:
        # Keep for patch generator to validate — do not trust yet
        clean["patch_unified_diff_untrusted"] = str(raw_diff)[:20000]
    return {"ok": True, "proposal": clean}
