"""Path / boundary / conflict safety for patch proposals."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def resolve_repo_file(repo_path: str | Path, rel: str) -> dict[str, Any]:
    raw = (rel or "").replace("\\", "/").lstrip("/")
    if not raw or raw.startswith("/") or ".." in raw.split("/"):
        return {"ok": False, "error": "path_traversal_or_absolute"}
    try:
        root = Path(repo_path).expanduser().resolve()
    except OSError as exc:
        return {"ok": False, "error": "repo_unreadable", "detail": str(exc)[:160]}
    if not root.is_dir():
        return {"ok": False, "error": "repo_not_directory"}
    candidate = (root / raw).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return {"ok": False, "error": "path_escapes_repo"}
    if candidate.is_symlink():
        # Resolve target and re-check boundary
        try:
            real = candidate.resolve()
            real.relative_to(root)
        except Exception:  # noqa: BLE001
            return {"ok": False, "error": "symlink_escape"}
    if not candidate.is_file():
        return {"ok": False, "error": "file_not_found", "path": raw}
    return {"ok": True, "root": root, "path": candidate, "rel": raw}


def read_repo_file(repo_path: str | Path, rel: str, *, max_bytes: int = 200_000) -> dict[str, Any]:
    resolved = resolve_repo_file(repo_path, rel)
    if not resolved.get("ok"):
        return resolved
    path: Path = resolved["path"]
    data = path.read_bytes()[: max(0, max_bytes)]
    # Reject NUL-heavy binaries
    if data.count(b"\x00") > 0:
        return {"ok": False, "error": "binary_file_unsupported", "rel": resolved["rel"]}
    text = data.decode("utf-8", errors="replace")
    return {
        "ok": True,
        "rel": resolved["rel"],
        "text": text,
        "encoding": "utf-8",
        "line_count": text.count("\n") + (1 if text and not text.endswith("\n") else 0),
    }


def parse_unified_diff_paths(diff: str) -> list[str]:
    paths: list[str] = []
    for line in (diff or "").splitlines():
        if line.startswith("+++ ") or line.startswith("--- "):
            part = line[4:].strip()
            if part in {"/dev/null"}:
                continue
            if part.startswith("a/") or part.startswith("b/"):
                part = part[2:]
            paths.append(part.split("\t")[0])
    return paths


def validate_diff_bounds(diff: str, *, allowed_rels: set[str] | None = None) -> dict[str, Any]:
    if not (diff or "").strip():
        return {"ok": False, "error": "empty_diff"}
    if "\x00" in diff:
        return {"ok": False, "error": "diff_contains_nul"}
    paths = parse_unified_diff_paths(diff)
    if not paths:
        return {"ok": False, "error": "diff_missing_file_headers"}
    for p in paths:
        norm = p.replace("\\", "/")
        if norm.startswith("/") or ".." in norm.split("/"):
            return {"ok": False, "error": "unsafe_diff_path", "detail": p}
        if allowed_rels is not None and norm not in allowed_rels and p not in allowed_rels:
            return {"ok": False, "error": "unrelated_file_in_diff", "detail": p}
    return {"ok": True, "paths": paths}


def detect_stale_context(file_text: str, *, line: int | None, needle: str | None) -> dict[str, Any]:
    if not needle:
        return {"ok": True, "stale": False, "reason": "no_needle"}
    if needle not in file_text:
        return {"ok": False, "stale": True, "reason": "snippet_not_found"}
    if line and line > 0:
        lines = file_text.splitlines()
        idx = max(0, min(len(lines), int(line)) - 1)
        window = "\n".join(lines[max(0, idx - 2) : idx + 3])
        if needle not in window and needle not in lines[idx]:
            return {
                "ok": True,
                "stale": True,
                "reason": "snippet_found_elsewhere_line_mismatch",
            }
    return {"ok": True, "stale": False}


def detect_conflicts(existing_diffs: list[str], new_diff: str) -> dict[str, Any]:
    new_paths = set(parse_unified_diff_paths(new_diff))
    conflicts: list[str] = []
    for old in existing_diffs:
        overlap = new_paths.intersection(parse_unified_diff_paths(old))
        if overlap:
            conflicts.extend(sorted(overlap))
    if conflicts:
        return {"ok": False, "error": "overlapping_patch", "paths": sorted(set(conflicts))}
    return {"ok": True}
