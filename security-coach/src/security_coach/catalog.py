"""Load JSON catalogs from bundled package data (or SECURITY_COACH_DATA override)."""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any


def package_root() -> Path:
    """
    Project root when running from a src-layout checkout (has pyproject.toml).
    Otherwise current working directory (safe for installed wheels + local var/).
    """
    here = Path(__file__).resolve()
    candidate = here.parents[2]
    if (candidate / "pyproject.toml").is_file():
        return candidate
    return Path.cwd()


def bundled_data_dir() -> Path:
    return Path(__file__).resolve().parent / "data"


def resolve_data_dir() -> Path:
    env = os.environ.get("SECURITY_COACH_DATA", "").strip()
    if env:
        path = Path(env).expanduser().resolve()
        if path.is_dir() and any(path.glob("*.json")):
            return path
    bundled = bundled_data_dir()
    if bundled.is_dir() and any(bundled.glob("*.json")):
        return bundled
    # Back-compat: repo-level ./data next to pyproject
    legacy = package_root() / "data"
    if legacy.is_dir() and any(legacy.glob("*.json")):
        return legacy
    return bundled


def _load_json(name: str) -> Any:
    path = resolve_data_dir() / name
    if not path.is_file():
        return {
            "_error": "catalog_missing",
            "path": str(path),
            "hint": "Bundled catalogs missing or set SECURITY_COACH_DATA.",
        }
    with path.open(encoding="utf-8") as f:
        return json.load(f)


@lru_cache(maxsize=8)
def load_json_cached(name: str) -> Any:
    return _load_json(name)


def load_checklist() -> Any:
    return load_json_cached("checklist-70.json")


def load_wstg() -> Any:
    return load_json_cached("wstg-136.json")


def load_adapters() -> Any:
    return load_json_cached("stack-adapters.json")


def load_check_map() -> Any:
    return load_json_cached("check-map.json")


def load_remediation() -> Any:
    return load_json_cached("remediation.json")


def load_automation_feasibility() -> Any:
    """Phase 12 feasibility registry (theoretical automation capacity; not live honesty)."""
    return load_json_cached("automation-feasibility.json")


def clear_catalog_cache() -> None:
    load_json_cached.cache_clear()


def checklist_items(data: Any | None = None) -> list[dict[str, Any]]:
    raw = data if data is not None else load_checklist()
    if isinstance(raw, dict) and "_error" in raw:
        return []
    if isinstance(raw, list):
        return [x for x in raw if isinstance(x, dict)]
    if isinstance(raw, dict) and isinstance(raw.get("items"), list):
        return [x for x in raw["items"] if isinstance(x, dict)]
    return []


def wstg_cases(data: Any | None = None) -> list[dict[str, Any]]:
    raw = data if data is not None else load_wstg()
    if isinstance(raw, dict) and "_error" in raw:
        return []
    if isinstance(raw, list):
        return [x for x in raw if isinstance(x, dict)]
    if isinstance(raw, dict) and isinstance(raw.get("cases"), list):
        return [x for x in raw["cases"] if isinstance(x, dict)]
    return []


def adapter_list(data: Any | None = None) -> list[dict[str, Any]]:
    raw = data if data is not None else load_adapters()
    if isinstance(raw, dict) and "_error" in raw:
        return []
    if isinstance(raw, list):
        return [x for x in raw if isinstance(x, dict)]
    if isinstance(raw, dict) and isinstance(raw.get("adapters"), list):
        return [x for x in raw["adapters"] if isinstance(x, dict)]
    return []
