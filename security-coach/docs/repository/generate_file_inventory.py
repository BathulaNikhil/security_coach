#!/usr/bin/env python3
"""Generate SECURITY_COACH_COMPLETE_FILE_INVENTORY.md + security_coach_file_inventory.json."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

# This file lives in docs/repository/ → parents[2] is security-coach root
ROOT = Path(__file__).resolve().parents[2]

EXCLUDE_DIR_NAMES = {
    ".venv",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".git",
    ".ruff_cache",
}
EXCLUDE_SUFFIXES = (".egg-info",)
EXCLUDE_FILES = {"assessments.db"}


def should_skip(path: Path, rel: str) -> bool:
    parts = path.parts
    for name in EXCLUDE_DIR_NAMES:
        if name in parts:
            return True
    if any(part.endswith(EXCLUDE_SUFFIXES) for part in parts):
        return True
    if path.name in EXCLUDE_FILES and "var" in parts:
        return True
    return False


def categorize(rel_posix: str) -> str:
    p = rel_posix.replace("\\", "/")
    if p.startswith("tests/"):
        return "test"
    if p.startswith("docs/"):
        return "docs"
    if p.startswith(".github/"):
        return "ci"
    if p.startswith("src/") and p.endswith(".py"):
        return "source"
    if p.startswith("src/security_coach/data/"):
        return "data"
    if p in {"pyproject.toml", "uv.lock", ".gitignore"} or p.startswith("examples/"):
        return "config"
    if p.endswith((".json", ".yaml", ".yml", ".toml", ".csv")) and "src/" in p:
        return "data"
    if p.endswith(".md") or p == "LICENSE":
        return "docs"
    if p.startswith("scripts/"):
        return "other"
    if p.startswith("var/"):
        return "other"
    return "other"


def is_new_marker(rel_posix: str) -> bool:
    p = rel_posix.replace("\\", "/")
    if p.startswith("src/security_coach/promptlib/"):
        return True
    if p.startswith("docs/prompts/"):
        return True
    if p == "tests/unit/test_promptlib.py":
        return True
    if p == "docs/mcp/prompt-reference.md":
        return True
    if p.startswith("docs/repository/"):
        return True
    return False


def walk_files() -> list[dict]:
    rows: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIR_NAMES and not d.endswith(EXCLUDE_SUFFIXES)]
        for fn in filenames:
            full = Path(dirpath) / fn
            rel = full.relative_to(ROOT)
            if should_skip(full, rel.as_posix()):
                continue
            st = full.stat()
            rel_posix = rel.as_posix()
            mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            rows.append(
                {
                    "path": rel_posix,
                    "size_bytes": st.st_size,
                    "mtime_iso": mtime,
                    "category": categorize(rel_posix),
                    "is_promptlib_new": is_new_marker(rel_posix),
                }
            )
    rows.sort(key=lambda r: r["path"])
    return rows


FOLDER_PURPOSES = """
| Path | Purpose |
|------|---------|
| `src/security_coach/` | Package root: CLI, engines, MCP, storage, prompt library |
| `src/security_coach/promptlib/` | **NEW** — versioned coaching prompt templates (1.0.0) |
| `src/security_coach/mcp/` | FastMCP stdio server (`server.py`) |
| `src/security_coach/dynamic/` | URL assessment runner + probe orchestration |
| `src/security_coach/static/` | Repository static analysis (no code execution) |
| `src/security_coach/services/` | `AssessmentService` shared by CLI and MCP |
| `src/security_coach/storage/` | SQLite persistence + migrations |
| `src/security_coach/verification/` | Phase 7 on-demand verification |
| `src/security_coach/risk/` | Phase 6 risk scoring and prioritization |
| `src/security_coach/data/` | Bundled catalogs and offline advisories |
| `tests/` | Unit tests + fixtures (`fixtures/` for static_safe / vuln repos) |
| `tests/unit/` | pytest modules (includes `test_promptlib.py`) |
| `docs/` | Architecture, security, MCP, release, **prompts**, **repository** inventory |
| `examples/` | Sample MCP client + config templates |
| `.github/workflows/` | CI (ruff, pytest matrix, wheel smoke) |
| `var/` | Local SQLite DB (gitignored), inventory generator script |
| `scripts/` | Maintainer utilities (not prompt library) |
"""


def write_outputs(rows: list[dict]) -> None:
    out_dir = ROOT / "docs" / "repository"
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "security_coach_file_inventory.json"
    md_path = out_dir / "SECURITY_COACH_COMPLETE_FILE_INVENTORY.md"

    manifest = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "root": str(ROOT),
        "excludes": sorted(EXCLUDE_DIR_NAMES) + list(EXCLUDE_SUFFIXES) + ["var/*.db"],
        "file_count": len(rows),
        "files": rows,
    }
    json_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    by_cat: dict[str, int] = {}
    new_count = 0
    for r in rows:
        by_cat[r["category"]] = by_cat.get(r["category"], 0) + 1
        if r["is_promptlib_new"]:
            new_count += 1

    lines = [
        "# Security Coach — complete file inventory",
        "",
        f"Generated: `{manifest['generated_at']}` by `docs/repository/generate_file_inventory.py`.",
        "",
        "## Scope",
        "",
        "Tree: `security-coach/` (repository root).",
        "",
        "Excluded: `.venv`, `__pycache__`, `.pytest_cache`, `dist`, `build`, `*.egg-info`, `var/*.db`, `.git`, `.ruff_cache`.",
        "",
        f"**{len(rows)}** files indexed · **{new_count}** marked **NEW** (promptlib + prompt docs).",
        "",
        "## Top-level folder purposes",
        "",
        FOLDER_PURPOSES.strip(),
        "",
        "## Entry points",
        "",
        "| Entry | Path | Notes |",
        "|-------|------|-------|",
        "| CLI | `src/security_coach/cli.py` | `security-coach` console script |",
        "| MCP | `src/security_coach/mcp/server.py` | `python -m security_coach.mcp.server` · prompts registered here |",
        "| Assessment engine | `src/security_coach/services/assessment.py` | Shared CLI/MCP service |",
        "| Dynamic engine | `src/security_coach/dynamic/` | URL probes |",
        "| Static engine | `src/security_coach/static/` | Repo heuristics |",
        "| Storage / migrations | `src/security_coach/storage/` | SQLite schema v4 |",
        "| Prompt library | `src/security_coach/promptlib/` | `PROMPT_LIBRARY_VERSION` 1.0.0 |",
        "| Tests | `tests/unit/` | `pytest tests/unit -q` |",
        "",
        "## Counts by category",
        "",
        "| Category | Files |",
        "|----------|------:|",
    ]
    for cat in sorted(by_cat):
        lines.append(f"| {cat} | {by_cat[cat]} |")

    lines.extend(
        [
            "",
            "## File listing",
            "",
            "| Path | Size (B) | mtime (UTC) | Category | NEW |",
            "|------|--------:|-------------|----------|:---:|",
        ]
    )
    for r in rows:
        flag = "✓" if r["is_promptlib_new"] else ""
        lines.append(f"| `{r['path']}` | {r['size_bytes']} | {r['mtime_iso']} | {r['category']} | {flag} |")

    lines.extend(
        [
            "",
            "## Machine-readable",
            "",
            f"Full JSON: [`security_coach_file_inventory.json`](./security_coach_file_inventory.json)",
            "",
        ]
    )
    md_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {json_path} ({len(rows)} files)")
    print(f"Wrote {md_path}")


if __name__ == "__main__":
    write_outputs(walk_files())