#!/usr/bin/env python3
"""Generate complete security-coach folder tree + flat file list from filesystem."""

from __future__ import annotations

import json
from pathlib import Path

# This file lives in docs/repository/ → parents[2] is security-coach root
ROOT = Path(__file__).resolve().parents[2]
EXCLUDE_DIRS = {
    ".venv",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".git",
    ".ruff_cache",
    "node_modules",
}
EXCLUDE_SUFFIXES = {".pyc", ".pyo"}


def main() -> None:
    files: list[str] = []
    dirs: set[str] = set()
    for p in ROOT.rglob("*"):
        rel = p.relative_to(ROOT)
        parts = rel.parts
        if any(part in EXCLUDE_DIRS for part in parts):
            continue
        if any(part.endswith(".egg-info") for part in parts):
            continue
        if p.is_dir():
            dirs.add(rel.as_posix())
            continue
        if p.suffix in EXCLUDE_SUFFIXES:
            continue
        if p.name.endswith(".db"):
            continue
        files.append(rel.as_posix())

    files = sorted(files)
    dirs_sorted = sorted(dirs)

    entries: dict = {}
    for d in dirs_sorted:
        cur = entries
        for part in d.split("/"):
            cur = cur.setdefault(part, {})
    for f in files:
        parts = f.split("/")
        cur = entries
        for part in parts[:-1]:
            cur = cur.setdefault(part, {})
        cur.setdefault("__files__", []).append(parts[-1])

    def render(node: dict, prefix: str = "") -> list[str]:
        out_lines: list[str] = []
        keys = sorted((k for k in node if k != "__files__"), key=str.lower)
        files_here = sorted(node.get("__files__", []), key=str.lower)
        items = [(k, True) for k in keys] + [(f, False) for f in files_here]
        for i, (item, is_dir) in enumerate(items):
            last = i == len(items) - 1
            branch = "└── " if last else "├── "
            out_lines.append(prefix + branch + item + ("/" if is_dir else ""))
            if is_dir:
                ext = "    " if last else "│   "
                out_lines.extend(render(node[item], prefix + ext))
        return out_lines

    tree_lines = ["security-coach/"] + render(entries)

    out_md = ROOT / "docs" / "repository" / "SECURITY_COACH_COMPLETE_FILE_INVENTORY.md"
    out_md.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Security Coach — complete file inventory",
        "",
        "Generated from the actual filesystem (not memory).",
        "",
        f"Root: `{ROOT.as_posix()}`",
        "",
        "Excluded: `.venv`, `__pycache__`, `.pytest_cache`, `dist`, `build`, `*.egg-info`, `*.db`, `.git`, `.ruff_cache`.",
        "",
        f"**{len(dirs_sorted)}** directories · **{len(files)}** files",
        "",
        "## Folder tree",
        "",
        "```",
        *tree_lines,
        "```",
        "",
        "## Flat file list (complete)",
        "",
    ]
    for f in files:
        lines.append(f"- `{f}`")
    lines.append("")
    out_md.write_text("\n".join(lines), encoding="utf-8")

    out_json = ROOT / "docs" / "repository" / "security_coach_file_inventory.json"
    out_json.write_text(
        json.dumps(
            {
                "root": "security-coach",
                "directory_count": len(dirs_sorted),
                "file_count": len(files),
                "directories": dirs_sorted,
                "files": files,
                "exclusions": sorted(EXCLUDE_DIRS)
                + ["*.egg-info", "*.db", "*.pyc", "*.pyo"],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    # Also write a plain tree for easy viewing
    tree_txt = ROOT / "docs" / "repository" / "SECURITY_COACH_FOLDER_TREE.txt"
    tree_txt.write_text("\n".join(tree_lines) + "\n", encoding="utf-8")

    print(f"dirs={len(dirs_sorted)} files={len(files)}")
    print(f"wrote {out_md}")
    print(f"wrote {out_json}")
    print(f"wrote {tree_txt}")
    print("\n".join(tree_lines))


if __name__ == "__main__":
    main()
