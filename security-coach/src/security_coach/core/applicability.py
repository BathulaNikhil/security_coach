"""Stack applicability decisions (Phase 5).

Distinguish applicable / not_applicable / unknown / blocked.
Do not mark N/A merely because an adapter is missing.
"""

from __future__ import annotations

from typing import Any

from security_coach.catalog import adapter_list
from security_coach.core.control_intelligence import get_control
from security_coach.stack import detect_stack

# Theme/category → stacks that commonly apply (hints, not hard exclusions)
_THEME_STACK_HINTS: dict[str, list[str]] = {
    "secrets": ["node-express", "python", "flask", "fastapi", "django", "java-spring", "docker"],
    "auth": ["node-express", "python", "flask", "fastapi", "django", "java-spring"],
    "injection": ["node-express", "python", "flask", "fastapi", "django", "java-spring", "postgresql"],
    "xss": ["react", "vue", "node-express"],
    "headers": ["nginx", "node-express", "python"],
    "cookies": ["node-express", "python", "flask", "fastapi", "django"],
    "docker": ["docker"],
    "database": ["postgresql"],
}

_CATEGORY_STACK_HINTS: dict[str, list[str]] = {
    "CLNT": ["react", "vue", "node-express"],
    "INJT": ["node-express", "python", "flask", "fastapi", "django", "java-spring", "postgresql"],
    "APIT": ["node-express", "python", "flask", "fastapi", "django", "java-spring"],
    "CONF": ["nginx", "docker", "node-express", "python"],
    "CRYP": ["nginx", "node-express", "python", "java-spring"],
    "WASM": [],  # rare — unknown unless evidence of WASM
}


def supported_stack_ids() -> list[str]:
    ids = []
    for a in adapter_list():
        sid = str(a.get("id") or "")
        if sid:
            ids.append(sid)
    # Ensure prompt-listed stacks appear even if adapters use aliases
    for required in (
        "node-express",
        "react",
        "vue",
        "python",
        "flask",
        "fastapi",
        "django",
        "java-spring",
        "docker",
        "nginx",
        "postgresql",
    ):
        if required not in ids:
            ids.append(required)
    return ids


def detect_project_stacks(repo_path: str | None) -> dict[str, Any]:
    if not repo_path:
        return {
            "ok": True,
            "decision_basis": "no_repo",
            "matched": [],
            "note": "Without a repository, stack applicability remains unknown — not N/A.",
        }
    detected = detect_stack(repo_path)
    matched = []
    for m in detected.get("matched") or []:
        matched.append(str(m.get("id") or m.get("name") or ""))
        for h in m.get("hints") or []:
            matched.append(str(h).lower().replace(" ", "-"))
    # Normalize common aliases
    normalized = set()
    for m in matched:
        ml = m.lower()
        normalized.add(ml)
        if ml in ("node", "express", "nodejs"):
            normalized.add("node-express")
        if ml == "spring":
            normalized.add("java-spring")
        if ml == "postgres":
            normalized.add("postgresql")
    return {
        "ok": bool(detected.get("ok")),
        "decision_basis": "markers",
        "matched": sorted(normalized),
        "raw": detected,
        "note": "Marker/dependency presence is a hint, not proof the technology is actively used.",
    }


def control_applicability(
    control_id: str,
    *,
    repo_path: str | None = None,
    stack_ids: list[str] | None = None,
    force_unknown: bool = False,
) -> dict[str, Any]:
    ctrl = get_control(control_id)
    if not ctrl:
        return {"ok": False, "error": "control_not_found", "control_id": control_id}

    if force_unknown or (stack_ids is None and not repo_path):
        return {
            "ok": True,
            "control_id": control_id,
            "decision": "unknown",
            "justification": "Insufficient stack information — do not default to N/A",
            "matched_stacks": [],
            "hint_stacks": [],
        }

    detected = detect_project_stacks(repo_path) if repo_path else {
        "matched": list(stack_ids or []),
        "decision_basis": "provided",
    }
    matched = set(detected.get("matched") or stack_ids or [])

    theme = str(ctrl.get("category") or "").lower()
    source = ctrl.get("source_catalog")
    hints: list[str] = []
    if source == "checklist-70":
        for key, stacks in _THEME_STACK_HINTS.items():
            if key in theme or key in str(ctrl.get("title") or "").lower():
                hints.extend(stacks)
    else:
        cat = str(ctrl.get("category") or "").upper()
        hints.extend(_CATEGORY_STACK_HINTS.get(cat, []))

    # WASM special-case: not applicable only with justification when stack known and no WASM hint
    if str(ctrl.get("source_reference") or "").upper().startswith("WSTG-WASM") or cat_is_wasm(ctrl):
        if matched and "wasm" not in {m.lower() for m in matched}:
            # Still unknown unless we positively know WASM is absent — markers rarely prove absence
            return {
                "ok": True,
                "control_id": control_id,
                "decision": "unknown",
                "justification": (
                    "WASM applicability cannot be denied from generic stack markers alone"
                ),
                "matched_stacks": sorted(matched),
                "hint_stacks": ["wasm"],
            }

    if not matched:
        return {
            "ok": True,
            "control_id": control_id,
            "decision": "unknown",
            "justification": "No stack markers matched; applicability unknown (not N/A)",
            "matched_stacks": [],
            "hint_stacks": sorted(set(hints)),
        }

    if hints and matched.isdisjoint(set(hints)):
        # Hints exist but no overlap — still usually "applicable" for web controls;
        # only return not_applicable for clearly stack-specific controls with explicit conditions.
        conditions = ctrl.get("applicability_conditions") or []
        if "requires_explicit_stack_match" in conditions:
            return {
                "ok": True,
                "control_id": control_id,
                "decision": "not_applicable",
                "justification": f"Required stacks {sorted(set(hints))} not detected in {sorted(matched)}",
                "matched_stacks": sorted(matched),
                "hint_stacks": sorted(set(hints)),
            }
        return {
            "ok": True,
            "control_id": control_id,
            "decision": "applicable",
            "justification": (
                "Web control treated as applicable; stack hints did not uniquely exclude it"
            ),
            "matched_stacks": sorted(matched),
            "hint_stacks": sorted(set(hints)),
        }

    return {
        "ok": True,
        "control_id": control_id,
        "decision": "applicable",
        "justification": "Stack markers present; control treated as in-scope pending review",
        "matched_stacks": sorted(matched),
        "hint_stacks": sorted(set(hints)),
    }


def cat_is_wasm(ctrl: dict[str, Any]) -> bool:
    return str(ctrl.get("category") or "").upper() == "WASM"


def applicability_map_for_repo(repo_path: str | None) -> dict[str, dict[str, Any]]:
    from security_coach.core.control_intelligence import all_controls

    out: dict[str, dict[str, Any]] = {}
    for c in all_controls():
        out[c["control_id"]] = control_applicability(c["control_id"], repo_path=repo_path)
    return out
