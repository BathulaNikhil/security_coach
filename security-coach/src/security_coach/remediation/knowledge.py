"""Deterministic remediation knowledge — extends catalog guidance; does not invent app behavior."""

from __future__ import annotations

from typing import Any

from security_coach.remediate import remediation_for
from security_coach.remediation.states import DETERMINISTIC, MANUAL_GUIDANCE

# Family → applicable check_id prefixes / exact ids
_FAMILY_PREFIXES: dict[str, tuple[str, ...]] = {
    "injection": ("inj.", "static.python.sql", "static.python.cmd", "static.js.sql", "static.js.cmd"),
    "authz": ("authz.", "api.bola", "api.function_authz", "api.auth_binding"),
    "authn": ("auth.", "cookies.", "api.auth"),
    "api": ("api.", "openapi."),
    "browser": ("browser.",),
    "headers": ("headers.", "transport.", "tls."),
    "business_logic": ("busl.",),
    "recon": ("recon.",),
    "static": ("static.",),
}

_STACK_HINTS: dict[str, dict[str, str]] = {
    "injection": {
        "python": "Use parameterized queries (DB-API qmark/named) or ORM bindparams; never f-strings/%% formatting into SQL.",
        "fastapi": "Prefer SQLAlchemy text().bindparams or ORM; validate path params with Path()/Query().",
        "flask": "Use SQLAlchemy session.execute with bound params; avoid string-built SQL in views.",
        "node": "Use parameterized queries (pg/$1, mysql2 placeholders); never concatenate into SQL.",
        "express": "Use prepared statements; validate req.params/body with a schema library.",
        "spring": "Use JdbcTemplate with ? placeholders or Spring Data repositories; never Statement with concat.",
        "postgresql": "Prefer prepared statements; enable statement logging in non-prod to verify binds.",
    },
    "browser": {
        "react": "Avoid dangerouslySetInnerHTML; encode untrusted text; use createElement/text nodes.",
        "vue": "Avoid v-html for untrusted data; prefer text interpolation.",
        "angular": "Prefer DomSanitizer carefully; default binding escapes text.",
        "javascript": "Use textContent / setAttribute with safe URLs; never assign untrusted HTML to innerHTML.",
    },
    "authz": {
        "python": "Enforce ownership/tenant checks in the service layer before every object load/mutate.",
        "fastapi": "Resolve current user/tenant from trusted auth context; compare to resource owner server-side.",
        "express": "Authorize after authn middleware; never trust client-supplied user_id/tenant_id alone.",
        "spring": "Use @PreAuthorize / method security with object-level checks, not UI-only gating.",
    },
    "headers": {
        "node": "Set security headers in reverse proxy or helmet middleware.",
        "nginx": "Add add_header directives for HSTS/CSP/XFO; prefer edge enforcement.",
        "python": "Set headers in ASGI/WSGI middleware or reverse proxy.",
    },
}


def family_for_check(check_id: str) -> str:
    cid = str(check_id or "")
    for family, prefixes in _FAMILY_PREFIXES.items():
        if any(cid.startswith(p) or cid == p.rstrip(".") for p in prefixes):
            return family
    return "general"


def stack_ids(stack: dict[str, Any] | None) -> list[str]:
    matched = (stack or {}).get("matched") or []
    ids: list[str] = []
    for m in matched:
        if isinstance(m, dict) and m.get("id"):
            ids.append(str(m["id"]).lower())
        hints = (m.get("hints") if isinstance(m, dict) else None) or []
        for h in hints:
            ids.append(str(h).lower())
    return sorted(set(ids))


def framework_guidance(check_id: str, stack: dict[str, Any] | None) -> list[dict[str, str]]:
    family = family_for_check(check_id)
    hints = _STACK_HINTS.get(family) or {}
    out: list[dict[str, str]] = []
    for sid in stack_ids(stack):
        if sid in hints:
            out.append({"stack": sid, "guidance": hints[sid]})
    return out


def knowledge_for(
    check_id: str,
    *,
    stack: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Merge catalog remediation with family rules and stack hints."""
    catalog = remediation_for(check_id) or {}
    family = family_for_check(check_id)
    return {
        "check_id": check_id,
        "family": family,
        "catalog": {
            "title": catalog.get("title"),
            "why": catalog.get("why"),
            "secure_pattern": catalog.get("secure_pattern") or catalog.get("remediation_guidance"),
            "verify": catalog.get("verify"),
            "impact": catalog.get("impact"),
        },
        "required_evidence": [
            "finding_status_and_severity",
            "probe_or_static_evidence_keys",
            "affected_surface_or_path_when_available",
        ],
        "preconditions": [
            "Finding must be Fail/Manual/Blocked with actionable evidence",
            "Do not invent auth flows, schemas, or business rules",
        ],
        "recommended_fix": catalog.get("secure_pattern")
        or catalog.get("remediation_guidance")
        or "Follow control-specific secure pattern from catalog; confirm with evidence.",
        "unsafe_alternatives": [
            "Disabling the control or test to force Pass",
            "Client-only checks without server enforcement",
            "Blindly trusting LLM output without validation",
        ],
        "framework_guidance": framework_guidance(check_id, stack),
        "regression_requirements": [
            "Re-run the originating probe/check",
            "Prefer Phase 18 scenario replay when a scenario exists",
            "Do not treat patch generation or approval as FIXED",
        ],
        "limitations": [
            "Catalog guidance is generic until source attribution is confirmed",
            "Framework hints apply only when stack adapters matched the repo",
        ],
        "patch_mode_default": preferred_patch_mode(check_id),
    }


def preferred_patch_mode(check_id: str) -> str:
    cid = str(check_id or "")
    # Narrow deterministic set — requires confirmed source in repo
    if cid.startswith("static.") and (
        "sql" in cid or "cmd" in cid or "path_traversal" in cid or "innerhtml" in cid or "eval" in cid
    ):
        return DETERMINISTIC
    if cid.startswith("cookies."):
        return DETERMINISTIC
    if cid.startswith("headers.") and any(x in cid for x in ("hsts", "xfo", "nosniff")):
        return DETERMINISTIC
    return MANUAL_GUIDANCE


def investigation_checklist(check_id: str, gaps: list[str]) -> list[str]:
    items = [
        f"Re-confirm finding {check_id} with current authorization and scope",
        "Collect or refresh evidence (headers, response, source path/line)",
        "Identify owning component and stack adapter",
        "Decide whether a patch is appropriate or manual change is required",
        "Define Phase 18 replay / verification expectations before claiming FIXED",
    ]
    for g in gaps:
        items.append(f"Fill evidence gap: {g}")
    return items
