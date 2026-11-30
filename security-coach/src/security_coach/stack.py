"""Detect tech stack from a TARGET_REPO path using adapter markers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .catalog import adapter_list, load_adapters

_BUILTIN_ADAPTERS: list[dict[str, Any]] = [
    {"id": "node", "name": "Node.js", "markers": ["package.json"], "hints": ["npm"]},
    {
        "id": "python",
        "name": "Python",
        "markers": ["pyproject.toml", "requirements.txt"],
        "hints": ["fastapi", "django"],
    },
    {"id": "go", "name": "Go", "markers": ["go.mod"], "hints": []},
    {"id": "docker", "name": "Docker", "markers": ["Dockerfile", "compose.yml", "docker-compose.yml"], "hints": []},
]


def _marker_exists(repo: Path, marker: str) -> bool:
    if "*" in marker:
        return any(repo.glob(marker)) or any(repo.rglob(marker))
    if (repo / marker).is_file():
        return True
    return any(repo.rglob(marker))


def detect_stack(repo_path: str | Path) -> dict[str, Any]:
    root = Path(repo_path).expanduser().resolve()
    if not root.is_dir():
        return {"ok": False, "error": "repo_path_not_a_directory", "repo_path": str(root), "matched": []}

    catalog_raw = load_adapters()
    adapters = adapter_list(catalog_raw) or _BUILTIN_ADAPTERS
    matched: list[dict[str, Any]] = []
    for adapter in adapters:
        markers = adapter.get("markers") or []
        if not isinstance(markers, list):
            continue
        hit = [m for m in markers if isinstance(m, str) and _marker_exists(root, m)]
        if hit:
            matched.append(
                {
                    "id": adapter.get("id") or adapter.get("name"),
                    "name": adapter.get("name") or adapter.get("id"),
                    "matched_markers": hit,
                    "hints": adapter.get("hints") or [],
                    "checks": adapter.get("checks") or [],
                }
            )
    return {
        "ok": True,
        "repo_path": str(root),
        "matched": matched,
    }
