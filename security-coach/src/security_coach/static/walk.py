"""Bounded, path-safe repository walk."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterator

_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "vendor",
    "target",
    ".idea",
    ".vscode",
}

_TEXT_SUFFIXES = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".go",
    ".php",
    ".rb",
    ".cs",
    ".env",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".sh",
    ".bash",
    ".md",
    ".txt",
    ".xml",
    ".properties",
    ".gradle",
}


def safe_resolve(repo: Path, candidate: Path) -> Path | None:
    try:
        root = repo.resolve()
        path = candidate.resolve()
    except OSError:
        return None
    try:
        path.relative_to(root)
    except ValueError:
        return None
    return path


def iter_repo_files(
    repo_path: str | Path,
    *,
    max_files: int = 2000,
    max_bytes: int = 512_000,
) -> Iterator[Path]:
    root = Path(repo_path).expanduser().resolve()
    if not root.is_dir():
        return
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        base = Path(dirpath)
        for name in filenames:
            if count >= max_files:
                return
            path = safe_resolve(root, base / name)
            if path is None or not path.is_file():
                continue
            try:
                if path.stat().st_size > max_bytes:
                    continue
            except OSError:
                continue
            suffix = path.suffix.lower()
            lname = path.name.lower()
            if lname in ("dockerfile", ".env") or lname.startswith(".env."):
                pass
            elif lname in ("docker-compose.yml", "compose.yml"):
                pass
            elif suffix not in _TEXT_SUFFIXES:
                continue
            count += 1
            yield path
