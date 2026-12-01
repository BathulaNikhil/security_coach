"""Isolated patch workspaces — directory copies; not OS sandboxing."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from security_coach.remediation.states import (
    WS_CLEANED,
    WS_CREATING,
    WS_EXPIRED,
    WS_READY,
)

# Workspace IDs are UUIDs from create_workspace — reject path separators / traversal.
_WORKSPACE_ID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def workspaces_root() -> Path:
    env = os.environ.get("SECURITY_COACH_WORKSPACES", "").strip()
    if env:
        root = Path(env).expanduser().resolve()
    else:
        from security_coach.config import default_db_path

        root = default_db_path().parent / "workspaces"
    root.mkdir(parents=True, exist_ok=True)
    return root


def resolve_workspace_dir(workspace_id: str) -> dict[str, Any]:
    """Jail workspace_id under workspaces_root — UUID only, no path traversal."""
    wid = (workspace_id or "").strip()
    if not wid or not _WORKSPACE_ID_RE.match(wid):
        return {"ok": False, "error": "invalid_workspace_id", "detail": "workspace_id must be a UUID"}
    root = workspaces_root().resolve()
    dest = (root / wid).resolve()
    try:
        dest.relative_to(root)
    except ValueError:
        return {"ok": False, "error": "workspace_path_escape", "detail": wid}
    return {"ok": True, "root": root, "path": dest, "workspace_id": wid}


def _fingerprint_tree(root: Path, *, limit_files: int = 500) -> dict[str, Any]:
    """Hash a bounded set of text-ish files for baseline comparison."""
    digests: dict[str, str] = {}
    count = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        if any(part.startswith(".") for part in Path(rel).parts if part not in {".", ".."}):
            # skip hidden/.git content for fingerprint stability
            if rel.startswith(".git/") or "/.git/" in f"/{rel}/":
                continue
        try:
            data = path.read_bytes()[:50_000]
        except OSError:
            continue
        if b"\x00" in data[:1024]:
            continue
        digests[rel] = hashlib.sha256(data).hexdigest()[:16]
        count += 1
        if count >= limit_files:
            break
    blob = json.dumps(digests, sort_keys=True).encode()
    return {
        "tree_fingerprint": hashlib.sha256(blob).hexdigest()[:32],
        "file_count": count,
        "files": digests,
    }


def _reject_symlink_escape(src: Path) -> list[str]:
    problems: list[str] = []
    root = src.resolve()
    for path in src.rglob("*"):
        if path.is_symlink():
            try:
                target = path.resolve()
                target.relative_to(root)
            except Exception:  # noqa: BLE001
                problems.append(str(path.relative_to(src)))
    return problems


def create_workspace(
    *,
    source_repo: str | Path,
    assessment_id: str | None = None,
    patch_id: str | None = None,
    operator: str = "operator",
) -> dict[str, Any]:
    """Create an isolated copy of source_repo. Original tree is never written."""
    try:
        src = Path(source_repo).expanduser().resolve()
    except OSError as exc:
        return {"ok": False, "error": "invalid_source_repo", "detail": str(exc)[:200]}
    if not src.is_dir():
        return {"ok": False, "error": "source_not_directory", "detail": str(src)}

    escapes = _reject_symlink_escape(src)
    if escapes:
        return {
            "ok": False,
            "error": "symlink_escape_in_source",
            "detail": escapes[:20],
            "limitation": "Refuse workspace creation when source contains escaping symlinks",
        }

    workspace_id = str(uuid4())
    dest = workspaces_root() / workspace_id
    record: dict[str, Any] = {
        "workspace_id": workspace_id,
        "status": WS_CREATING,
        "source_repo": str(src),
        "workspace_path": str(dest),
        "assessment_id": assessment_id,
        "patch_id": patch_id,
        "operator": operator,
        "isolation_mechanism": "directory_copy",
        "isolation_claims": {
            "os_sandbox": False,
            "network_restricted": False,
            "separate_directory": True,
            "uuid_path_jail": True,
            "symlink_escape_rejected": True,
            "source_tree_never_written": True,
            "supported_stronger_isolation": "none_builtin",
            "operator_note": (
                "Security Coach uses a UUID-jailed directory copy with symlink escape rejection. "
                "It does not provide OS-level sandboxing, container isolation, or network policy. "
                "Treat patches as isolated copies only."
            ),
        },
        "created_at": _now(),
        "operation_log": [{"at": _now(), "event": "creating"}],
    }

    baseline = _fingerprint_tree(src)
    record["source_baseline"] = {
        "tree_fingerprint": baseline["tree_fingerprint"],
        "file_count": baseline["file_count"],
    }

    try:
        dest.mkdir(parents=True, exist_ok=False)

        def _ignore(directory: str, names: list[str]) -> set[str]:
            ignored: set[str] = set()
            for name in names:
                p = Path(directory) / name
                if p.is_symlink():
                    ignored.add(name)
                if name in {".git", "node_modules", "__pycache__", ".venv", "venv"}:
                    ignored.add(name)
            return ignored

        shutil.copytree(src, dest, dirs_exist_ok=True, ignore=_ignore, symlinks=False)
    except OSError as exc:
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        return {"ok": False, "error": "workspace_create_failed", "detail": str(exc)[:300]}

    after_source = _fingerprint_tree(src)
    source_untouched = after_source["tree_fingerprint"] == baseline["tree_fingerprint"]
    record["status"] = WS_READY
    record["workspace_baseline"] = {
        "tree_fingerprint": _fingerprint_tree(dest)["tree_fingerprint"],
    }
    record["source_integrity"] = {
        "fingerprint_unchanged_after_copy": source_untouched,
        "before": baseline["tree_fingerprint"],
        "after": after_source["tree_fingerprint"],
    }
    if not source_untouched:
        record["status"] = WS_CREATING
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        return {
            "ok": False,
            "error": "source_modified_during_copy",
            "detail": "Source tree fingerprint changed during workspace creation — refusing workspace",
            "limitation": "Directory copy only — not an OS sandbox",
        }
    record["operation_log"].append({"at": _now(), "event": "ready"})
    _write_manifest(dest, record)
    return {
        "ok": True,
        "workspace": record,
        "limitation": (
            "Directory copy with UUID jail and symlink rejection — not an OS sandbox, "
            "container, or network-isolated environment"
        ),
    }


def _write_manifest(dest: Path, record: dict[str, Any]) -> None:
    manifest = dest / ".security-coach-workspace.json"
    manifest.write_text(json.dumps(record, indent=2), encoding="utf-8")


def load_workspace(workspace_id: str) -> dict[str, Any]:
    resolved = resolve_workspace_dir(workspace_id)
    if not resolved.get("ok"):
        return resolved
    dest: Path = resolved["path"]
    manifest = dest / ".security-coach-workspace.json"
    if not manifest.is_file():
        return {"ok": False, "error": "workspace_not_found", "detail": resolved["workspace_id"]}
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": "workspace_manifest_corrupt", "detail": str(exc)[:200]}
    if data.get("status") == WS_CLEANED:
        return {"ok": False, "error": "workspace_cleaned", "workspace": data}
    data["workspace_path"] = str(dest)
    return {"ok": True, "workspace": data}


def update_workspace(workspace_id: str, **fields: Any) -> dict[str, Any]:
    loaded = load_workspace(workspace_id)
    if not loaded.get("ok"):
        return loaded
    resolved = resolve_workspace_dir(workspace_id)
    if not resolved.get("ok"):
        return resolved
    ws = dict(loaded["workspace"])
    log = list(ws.get("operation_log") or [])
    for k, v in fields.items():
        ws[k] = v
    if "status" in fields:
        log.append({"at": _now(), "event": str(fields["status"])})
    ws["operation_log"] = log[-100:]
    ws["updated_at"] = _now()
    dest: Path = resolved["path"]
    ws["workspace_path"] = str(dest)
    _write_manifest(dest, ws)
    return {"ok": True, "workspace": ws}


def list_workspaces(*, limit: int = 50) -> dict[str, Any]:
    root = workspaces_root()
    rows: list[dict[str, Any]] = []
    for child in sorted(root.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if not child.is_dir():
            continue
        loaded = load_workspace(child.name)
        if loaded.get("ok") or loaded.get("error") == "workspace_cleaned":
            ws = loaded.get("workspace") or {}
            rows.append(
                {
                    "workspace_id": ws.get("workspace_id") or child.name,
                    "status": ws.get("status"),
                    "source_repo": ws.get("source_repo"),
                    "patch_id": ws.get("patch_id"),
                    "created_at": ws.get("created_at"),
                }
            )
        if len(rows) >= limit:
            break
    return {"ok": True, "count": len(rows), "workspaces": rows}


def cleanup_workspace(
    workspace_id: str,
    *,
    confirm_cleanup: bool = False,
    operator: str = "operator",
) -> dict[str, Any]:
    if not confirm_cleanup:
        return {
            "ok": False,
            "error": "confirmation_required",
            "detail": "Pass confirm_cleanup=True / --confirm-cleanup",
        }
    resolved = resolve_workspace_dir(workspace_id)
    if not resolved.get("ok"):
        return resolved
    dest: Path = resolved["path"]
    wid = resolved["workspace_id"]
    if not dest.exists():
        return {"ok": False, "error": "workspace_not_found", "detail": wid}
    # Mark cleaned before delete when possible
    manifest = dest / ".security-coach-workspace.json"
    record: dict[str, Any] = {}
    if manifest.is_file():
        try:
            record = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            record = {"workspace_id": wid}
    record["status"] = WS_CLEANED
    record["cleaned_at"] = _now()
    record["cleaned_by"] = operator
    try:
        shutil.rmtree(dest)
    except OSError as exc:
        return {"ok": False, "error": "cleanup_failed", "detail": str(exc)[:200]}
    # Persist cleaned stub for audit (name is UUID-validated; still jail under root)
    stub = (resolved["root"] / f"{wid}.cleaned.json").resolve()
    try:
        stub.relative_to(resolved["root"])
    except ValueError:
        return {"ok": False, "error": "workspace_path_escape", "detail": wid}
    stub.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return {
        "ok": True,
        "workspace_id": wid,
        "status": WS_CLEANED,
        "original_repo_untouched": True,
        "limitation": "Cleanup removes isolated copy only",
    }


def expire_if_needed(workspace: dict[str, Any], *, max_age_hours: float = 72.0) -> dict[str, Any]:
    created = workspace.get("created_at")
    if not created:
        return workspace
    try:
        ts = datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError:
        return workspace
    age_h = (datetime.now(timezone.utc) - ts).total_seconds() / 3600.0
    if age_h > max_age_hours and workspace.get("status") not in {WS_CLEANED, WS_EXPIRED}:
        workspace = dict(workspace)
        workspace["status"] = WS_EXPIRED
    return workspace
