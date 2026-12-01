"""Generate reviewable patch proposals — never writes into the user worktree."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from security_coach.remediation.patch.safety import (
    detect_conflicts,
    detect_stale_context,
    read_repo_file,
    validate_diff_bounds,
)
from security_coach.remediation.states import (
    AI_ASSISTED,
    DETERMINISTIC,
    MANUAL_GUIDANCE,
    UNSUPPORTED,
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _unified_hunk(rel: str, old_line: str, new_line: str, *, line_no: int) -> str:
    """Minimal single-line replacement hunk."""
    return (
        f"--- a/{rel}\n"
        f"+++ b/{rel}\n"
        f"@@ -{line_no},1 +{line_no},1 @@\n"
        f"-{old_line.rstrip()}\n"
        f"+{new_line.rstrip()}\n"
    )


def _try_parameterize_python_sql(old: str) -> str | None:
    """Rewrite only simple f-string / .format SELECT patterns — reject ambiguous SQL."""
    import re

    s = old.rstrip()
    # f"...{var}..." single interpolation into quoted SQL fragment
    m = re.search(
        r"""(?P<lhs>.*=\s*)f(?P<q>["'])(?P<body>.*?\{(?P<var>[A-Za-z_][\w]*)\}.*?)(?P=q)(?P<trail>\s*)$""",
        s,
    )
    if m and "SELECT" in m.group("body").upper() and m.group("body").count("{") == 1:
        body = m.group("body")
        var = m.group("var")
        # Replace {var} with ? placeholder; keep surrounding quotes structure honest
        new_body = re.sub(r"\{" + re.escape(var) + r"\}", "?", body)
        # Drop quotes around ? if pattern was '{var}' / "{var}"
        new_body = new_body.replace("'?'", "?").replace('"?"', "?")
        indent = re.match(r"^(\s*)", s)
        prefix = indent.group(1) if indent else ""
        # Tuple unpack keeps a single-line, reviewable, syntactically valid rewrite
        lhs = m.group("lhs").lstrip()
        # "query = " → "query, _params = "
        if "=" in lhs:
            name = lhs.split("=", 1)[0].rstrip()
            return (
                f"{prefix}{name}, _params = {m.group('q')}{new_body}{m.group('q')}, ({var},)  "
                f"# SECURITY: parameterized — confirm DB-API placeholder style"
            )
    return None


def _try_secure_cookie_flags(old: str) -> str | None:
    s = old.rstrip()
    low = s.lower()
    if "set_cookie" not in low and "setcookie" not in low and "cookie(" not in low:
        return None
    if "httponly" in low and "secure" in low and "samesite" in low:
        return None
    # Python/Flask-like set_cookie(...)
    if "set_cookie(" in s and s.rstrip().endswith(")"):
        inner = s[: s.rfind(")")]
        extras = []
        if "httponly" not in low:
            extras.append("httponly=True")
        if "secure" not in low:
            extras.append("secure=True")
        if "samesite" not in low:
            extras.append('samesite="Lax"')
        if not extras:
            return None
        return inner + ", " + ", ".join(extras) + ")"
    return None


def _try_header_assignment(old: str, check_id: str) -> str | None:
    s = old.rstrip()
    # Only rewrite obvious empty/missing header string assignments
    if "hsts" in check_id and "Strict-Transport-Security" in s and ('""' in s or "''" in s):
        return s.replace('""', '"max-age=31536000; includeSubDomains"', 1).replace(
            "''", "'max-age=31536000; includeSubDomains'", 1
        )
    if "nosniff" in check_id and "X-Content-Type-Options" in s and ('""' in s or "''" in s):
        return s.replace('""', '"nosniff"', 1).replace("''", "'nosniff'", 1)
    if "xfo" in check_id and "X-Frame-Options" in s and ('""' in s or "''" in s):
        return s.replace('""', '"DENY"', 1).replace("''", "'DENY'", 1)
    return None


def _deterministic_static_patch(
    *,
    repo_path: str,
    rca: dict[str, Any],
    existing_diffs: list[str],
) -> dict[str, Any]:
    source = rca.get("source") or {}
    rel = source.get("path")
    if not rel:
        return {"ok": False, "mode": UNSUPPORTED, "error": "missing_source_path"}
    if source.get("attribution") != "confirmed":
        return {"ok": False, "mode": MANUAL_GUIDANCE, "error": "source_unconfirmed"}

    loaded = read_repo_file(repo_path, str(rel))
    if not loaded.get("ok"):
        return {"ok": False, "mode": MANUAL_GUIDANCE, "error": loaded.get("error"), "detail": loaded}

    text = loaded["text"]
    needle = source.get("snippet_redacted") or ""
    line = source.get("line")
    try:
        line_i = int(line) if line is not None else 1
    except (TypeError, ValueError):
        line_i = 1

    stale = detect_stale_context(text, line=line_i, needle=needle if needle else None)
    if stale.get("stale") and needle:
        return {
            "ok": False,
            "mode": MANUAL_GUIDANCE,
            "error": "stale_source_context",
            "detail": stale,
        }

    lines = text.splitlines()
    idx = max(0, min(len(lines) - 1, line_i - 1)) if lines else 0
    # Prefer the line that still contains the evidence needle when present
    if needle:
        for i, ln in enumerate(lines):
            if needle in ln:
                idx = i
                break
    old = lines[idx] if lines else ""
    check_id = str(rca.get("check_id") or "")

    # Prefer high-confidence deterministic rewrites; else annotate
    explanation = ""
    new = ""
    if "sql" in check_id and (
        'f"' in old or "f'" in old or ".format(" in old or "% " in old or "SELECT" in old.upper()
    ):
        rewritten = _try_parameterize_python_sql(old)
        if rewritten:
            new = rewritten
            explanation = (
                "Convert simple f-string/format SQL to a parameterized placeholder form; "
                "verify driver bind style (qmark/named) before production use."
            )
        else:
            new = (
                old.rstrip()
                + "  # SECURITY: use bound parameters — do not concatenate untrusted input into SQL"
            )
            explanation = "Annotate unsafe SQL construction; developer must convert to bound parameters."
    elif "cookie" in check_id:
        rewritten = _try_secure_cookie_flags(old)
        if rewritten:
            new = rewritten
            explanation = "Add Secure/HttpOnly/SameSite flags when clearly absent on a cookie setter line."
        else:
            return {
                "ok": False,
                "mode": MANUAL_GUIDANCE,
                "error": "ambiguous_cookie_context",
                "explanation": "Cookie semantics unclear — manual Secure/HttpOnly/SameSite review required.",
            }
    elif check_id.startswith("headers.") and ("hsts" in check_id or "xfo" in check_id or "nosniff" in check_id):
        rewritten = _try_header_assignment(old, check_id)
        if rewritten:
            new = rewritten
            explanation = "Narrow header assignment correction for a clearly identified setter line."
        else:
            return {
                "ok": False,
                "mode": MANUAL_GUIDANCE,
                "error": "ambiguous_header_context",
                "explanation": "Header/CSP policy needs explicit application context — guidance only.",
            }
    elif "cmd" in check_id or "eval" in check_id:
        new = (
            old.rstrip()
            + "  # SECURITY: avoid shell/eval with untrusted input; use safe APIs"
        )
        explanation = "Annotate dangerous call site; requires developer-chosen safe API."
    elif "innerhtml" in check_id.lower() or "html" in check_id:
        new = old.rstrip() + "  # SECURITY: prefer textContent / encoded output over raw HTML"
        explanation = "Annotate unsafe HTML sink; convert to safe DOM/text APIs."
    elif "path_traversal" in check_id:
        new = old.rstrip() + "  # SECURITY: normalize and jail paths under an allow-listed root"
        explanation = "Annotate path handling; enforce root jail + normalization."
    else:
        return {
            "ok": False,
            "mode": MANUAL_GUIDANCE,
            "error": "no_deterministic_rule_for_check",
            "explanation": "Use catalog guidance; automatic patch not available for this rule.",
        }

    if new == old:
        return {"ok": False, "mode": MANUAL_GUIDANCE, "error": "no_change"}

    diff = _unified_hunk(str(rel), old, new, line_no=idx + 1)
    bounds = validate_diff_bounds(diff, allowed_rels={str(rel)})
    if not bounds.get("ok"):
        return {"ok": False, "mode": UNSUPPORTED, "error": bounds.get("error"), "detail": bounds}
    conflicts = detect_conflicts(existing_diffs, diff)
    if not conflicts.get("ok"):
        return {"ok": False, "mode": UNSUPPORTED, "error": conflicts.get("error"), "detail": conflicts}

    return {
        "ok": True,
        "mode": DETERMINISTIC,
        "unified_diff": diff,
        "affected_files": [str(rel)],
        "explanation": explanation,
        "limitations": [
            "Annotation/guidance hunk — not a complete parameterized rewrite",
            "Does not prove the vulnerability is fixed",
            "Does not modify the working tree",
        ],
        "complexity": "low",
        "compatibility_impact": "Comment-only change should be low risk; follow-up code change required",
    }


def generate_patch_proposal(
    *,
    remediation: dict[str, Any],
    rca: dict[str, Any],
    repo_path: str | None,
    mode: str | None = None,
    ai_proposal: dict[str, Any] | None = None,
    existing_diffs: list[str] | None = None,
) -> dict[str, Any]:
    """Create a patch proposal artifact bound to a remediation record."""
    existing = existing_diffs or []
    requested = (mode or remediation.get("preferred_patch_mode") or MANUAL_GUIDANCE).upper()
    patch_id = str(uuid4())
    base = {
        "patch_id": patch_id,
        "remediation_id": remediation.get("remediation_id"),
        "assessment_id": remediation.get("assessment_id"),
        "finding_id": remediation.get("finding_id"),
        "check_id": remediation.get("check_id"),
        "created_at": _now(),
        "applies_to_worktree": False,
    }

    if requested == AI_ASSISTED:
        if not ai_proposal:
            return {
                **base,
                "ok": False,
                "mode": AI_ASSISTED,
                "error": "missing_ai_proposal",
                "status_hint": MANUAL_GUIDANCE,
            }
        untrusted = ai_proposal.get("patch_unified_diff_untrusted")
        files = list(ai_proposal.get("affected_files") or [])
        if untrusted:
            if not repo_path:
                return {**base, "ok": False, "mode": AI_ASSISTED, "error": "repo_path_required_for_ai_diff"}
            bounds = validate_diff_bounds(untrusted, allowed_rels=set(files) if files else None)
            if not bounds.get("ok"):
                return {**base, "ok": False, "mode": AI_ASSISTED, "error": bounds.get("error"), "detail": bounds}
            conflicts = detect_conflicts(existing, untrusted)
            if not conflicts.get("ok"):
                return {**base, "ok": False, "mode": AI_ASSISTED, "error": conflicts.get("error")}
            return {
                **base,
                "ok": True,
                "mode": AI_ASSISTED,
                "unified_diff": untrusted,
                "affected_files": bounds.get("paths") or files,
                "explanation": ai_proposal.get("recommended_fix"),
                "limitations": [ai_proposal.get("limitations") or "AI proposal untrusted until validated"],
                "ai_summary": ai_proposal.get("summary"),
            }
        # AI guidance without diff
        return {
            **base,
            "ok": True,
            "mode": MANUAL_GUIDANCE,
            "unified_diff": None,
            "affected_files": files,
            "explanation": ai_proposal.get("recommended_fix"),
            "limitations": [
                ai_proposal.get("limitations") or "",
                "No unified diff produced — guidance only",
            ],
            "ai_summary": ai_proposal.get("summary"),
            "developer_decisions": ai_proposal.get("developer_decisions") or [],
        }

    if requested == DETERMINISTIC:
        if not repo_path:
            return {
                **base,
                "ok": False,
                "mode": MANUAL_GUIDANCE,
                "error": "repo_path_required_for_deterministic_patch",
                "explanation": (rca.get("knowledge") or {}).get("recommended_fix"),
            }
        result = _deterministic_static_patch(repo_path=repo_path, rca=rca, existing_diffs=existing)
        return {**base, **result}

    # Default: manual guidance, no diff
    knowledge = rca.get("knowledge") or {}
    return {
        **base,
        "ok": True,
        "mode": MANUAL_GUIDANCE,
        "unified_diff": None,
        "affected_files": [],
        "explanation": knowledge.get("recommended_fix")
        or "Follow catalog secure pattern; insufficient context for an automatic patch.",
        "limitations": knowledge.get("limitations") or [],
        "investigation_checklist": rca.get("investigation_checklist") or [],
        "developer_decisions": [
            "Confirm root cause in application code",
            "Choose framework-appropriate secure API",
        ],
    }
