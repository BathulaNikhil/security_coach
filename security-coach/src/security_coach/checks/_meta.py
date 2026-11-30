"""Attach checklist / WSTG ids from check-map.json."""

from __future__ import annotations

from typing import Any

from ..catalog import load_check_map


def map_for(check_id: str) -> dict[str, Any]:
    raw = load_check_map()
    if isinstance(raw, dict) and "_error" in raw:
        return {}
    checks = raw.get("checks") if isinstance(raw, dict) else None
    if isinstance(checks, dict):
        return checks.get(check_id) or {}
    if isinstance(checks, list):
        for row in checks:
            if isinstance(row, dict) and row.get("id") == check_id:
                return row
    return {}
