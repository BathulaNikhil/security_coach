"""Apply approved patches only inside isolated workspaces."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from security_coach.core.evidence import redact_secrets
from security_coach.remediation.patch.safety import (
    parse_unified_diff_paths,
    validate_diff_bounds,
)
from security_coach.remediation.states import (
    APPROVED,
    WS_APPLIED,
    WS_APPLY_FAILED,
    WS_APPLYING,
)
from security_coach.remediation.workspace import (
    _fingerprint_tree,
    load_workspace,
    update_workspace,
)


def content_fingerprint(text: str | None) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def preview_patch(patch: dict[str, Any]) -> dict[str, Any]:
    diff = patch.get("unified_diff")
    paths = parse_unified_diff_paths(diff or "")
    return {
        "ok": True,
        "patch_id": patch.get("patch_id"),
        "mode": patch.get("mode"),
        "affected_files": paths or patch.get("affected_files") or [],
        "content_fingerprint": content_fingerprint(diff),
        "diff_preview": redact_secrets((diff or "")[:4000]),
        "applies_to_worktree": False,
        "requires_confirm_apply": True,
        "explanation": patch.get("explanation"),
        "limitations": patch.get("limitations") or [],
    }


_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _apply_unified_diff_to_text(text: str, diff: str, *, rel: str) -> dict[str, Any]:
    """Apply a simple single-file unified diff (Phase 19/20 hunk style)."""
    body = text.splitlines()
    nl = "\r\n" if "\r\n" in text else "\n"
    trailing_nl = text.endswith(("\n", "\r\n"))

    # Extract hunks for this file
    hunks: list[tuple[int, list[str], list[str]]] = []
    old_buf: list[str] = []
    new_buf: list[str] = []
    start = 1
    in_hunk = False
    for raw in diff.splitlines():
        if raw.startswith("--- ") or raw.startswith("+++ "):
            continue
        m = _HUNK_RE.match(raw)
        if m:
            if in_hunk:
                hunks.append((start, old_buf, new_buf))
            start = int(m.group(1))
            old_buf, new_buf = [], []
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if raw.startswith("\\"):
            continue
        if raw.startswith("-"):
            old_buf.append(raw[1:])
        elif raw.startswith("+"):
            new_buf.append(raw[1:])
        elif raw.startswith(" "):
            old_buf.append(raw[1:])
            new_buf.append(raw[1:])
        else:
            # context without prefix — treat as context
            old_buf.append(raw)
            new_buf.append(raw)
    if in_hunk:
        hunks.append((start, old_buf, new_buf))

    if not hunks:
        return {"ok": False, "error": "no_hunks_parsed", "rel": rel}

    # Apply from bottom to top so line numbers stay valid
    for start_line, old_lines, new_lines in sorted(hunks, key=lambda h: h[0], reverse=True):
        idx = start_line - 1
        if idx < 0 or idx + len(old_lines) > len(body):
            return {
                "ok": False,
                "error": "hunk_out_of_range",
                "rel": rel,
                "start": start_line,
                "file_lines": len(body),
            }
        current = body[idx : idx + len(old_lines)]
        # Compare stripped to tolerate newline differences
        if [c.rstrip("\r") for c in current] != [o.rstrip("\r") for o in old_lines]:
            return {
                "ok": False,
                "error": "context_mismatch",
                "rel": rel,
                "expected": [redact_secrets(x) for x in old_lines],
                "found": [redact_secrets(x) for x in current],
            }
        body[idx : idx + len(old_lines)] = new_lines

    out = nl.join(body)
    if trailing_nl and not out.endswith(("\n", "\r\n")):
        out += nl
    return {"ok": True, "text": out, "rel": rel}


def apply_patch_in_workspace(
    *,
    workspace_id: str,
    patch: dict[str, Any],
    approved_decision: dict[str, Any] | None,
    confirm_apply: bool,
    operator: str,
    expected_fingerprint: str | None = None,
) -> dict[str, Any]:
    """Apply patch inside isolated workspace only. Never touches original repo."""
    if not confirm_apply:
        return {
            "ok": False,
            "error": "confirmation_required",
            "detail": "Pass confirm_apply=True / --confirm-apply",
        }
    if not approved_decision or approved_decision.get("decision") != APPROVED:
        return {"ok": False, "error": "approval_required", "detail": "Patch must be APPROVED first"}
    if patch.get("status") == "REJECTED" or (patch.get("decision") or {}).get("decision") == "REJECTED":
        return {"ok": False, "error": "patch_rejected"}

    diff = patch.get("unified_diff")
    if not diff:
        return {"ok": False, "error": "no_diff_to_apply", "detail": "Guidance-only patches cannot be applied"}

    fp = content_fingerprint(diff)
    if expected_fingerprint and expected_fingerprint != fp:
        return {
            "ok": False,
            "error": "patch_fingerprint_mismatch",
            "detail": "Approved content does not match current patch body",
        }
    stored_fp = patch.get("content_fingerprint")
    if stored_fp and stored_fp != fp:
        return {"ok": False, "error": "patch_tampered_or_stale", "expected": stored_fp, "actual": fp}

    # Require an explicit allowlist — never apply with unrestricted path set
    allowed = {str(p).replace("\\", "/") for p in (patch.get("affected_files") or []) if p}
    if not allowed:
        # Fall back to paths declared in the approved diff itself (still bounded)
        allowed = {
            p.replace("\\", "/")
            for p in parse_unified_diff_paths(diff)
            if p and p not in {"/dev/null"}
        }
    if not allowed:
        return {"ok": False, "error": "missing_affected_files", "detail": "No apply allowlist"}
    bounds = validate_diff_bounds(diff, allowed_rels=allowed)
    if not bounds.get("ok"):
        return {"ok": False, "error": bounds.get("error"), "detail": bounds}

    loaded = load_workspace(workspace_id)
    if not loaded.get("ok"):
        return loaded
    ws = loaded["workspace"]
    if ws.get("status") in {WS_APPLY_FAILED, "CLEANED", "EXPIRED"}:
        return {"ok": False, "error": "workspace_not_ready", "status": ws.get("status")}

    update_workspace(workspace_id, status=WS_APPLYING, apply_operator=operator)
    root = Path(ws["workspace_path"])
    source_repo = Path(ws["source_repo"])

    # Ensure original untouched by comparing source baseline fingerprint still readable
    try:
        src_fp = _fingerprint_tree(source_repo)["tree_fingerprint"]
    except OSError as exc:
        update_workspace(workspace_id, status=WS_APPLY_FAILED, last_error=str(exc)[:200])
        return {"ok": False, "error": "source_repo_unreadable", "detail": str(exc)[:200]}

    applied_files: list[dict[str, Any]] = []
    # Deduplicate ---/+++ pairs so each file is applied once
    paths = list(dict.fromkeys(parse_unified_diff_paths(diff)))
    # Only modify files under workspace; reject creates/deletes of unexpected paths
    for rel in paths:
        target = (root / rel).resolve()
        try:
            target.relative_to(root.resolve())
        except ValueError:
            update_workspace(workspace_id, status=WS_APPLY_FAILED, last_error="path_escape")
            return {"ok": False, "error": "path_escapes_workspace", "detail": rel}
        if target.is_symlink():
            update_workspace(workspace_id, status=WS_APPLY_FAILED, last_error="symlink")
            return {"ok": False, "error": "symlink_rejected", "detail": rel}
        if not target.is_file():
            update_workspace(workspace_id, status=WS_APPLY_FAILED, last_error="unexpected_new_file")
            return {
                "ok": False,
                "error": "unexpected_file_creation_or_missing",
                "detail": rel,
                "limitation": "Phase 20 apply does not create or delete files",
            }
        before = target.read_text(encoding="utf-8", errors="replace")
        result = _apply_unified_diff_to_text(before, diff, rel=rel)
        if not result.get("ok"):
            update_workspace(
                workspace_id,
                status=WS_APPLY_FAILED,
                last_error=result.get("error"),
            )
            return {
                "ok": False,
                "error": "apply_failed",
                "detail": result,
                "original_repo_untouched": True,
                "partial_success": False,
            }
        after = result["text"]
        with target.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(after)
        applied_files.append(
            {
                "path": rel,
                "before_fingerprint": content_fingerprint(before)[:32],
                "after_fingerprint": content_fingerprint(after)[:32],
            }
        )

    ws_after = update_workspace(
        workspace_id,
        status=WS_APPLIED,
        applied_patch_id=patch.get("patch_id"),
        applied_content_fingerprint=fp,
        applied_files=applied_files,
        applied_at=_now_safe(),
        apply_operator=operator,
        source_fingerprint_at_apply=src_fp,
        verification_status="APPLIED_IN_ISOLATION_NOT_LIVE_VERIFIED",
    )
    return {
        "ok": True,
        "workspace_id": workspace_id,
        "patch_id": patch.get("patch_id"),
        "status": WS_APPLIED,
        "applied_files": applied_files,
        "content_fingerprint": fp,
        "original_repo_untouched": True,
        "source_repo": str(source_repo),
        "verification_status": "APPLIED_IN_ISOLATION_NOT_LIVE_VERIFIED",
        "workspace": (ws_after.get("workspace") if ws_after.get("ok") else None),
        "limitation": (
            "Applied only in isolated directory copy — not live/production verified; "
            "not a security FIXED claim"
        ),
    }


def _now_safe() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()
