"""Checklist ↔ WSTG helpers for MCP/CLI coaching."""

from __future__ import annotations

from typing import Any

from .catalog import checklist_items

# Reuse mapping from former MCP tools (INJT/CRYP codes).
CHECKLIST_TO_WSTG: dict[int, list[str]] = {
    1: ["INFO", "CONF"],
    2: ["INFO", "CONF"],
    3: ["INFO", "CONF"],
    4: ["ATHN", "SESS"],
    5: ["ATHZ"],
    6: ["ATHZ"],
    16: ["INJT"],
    17: ["INJT"],
    19: ["INJT", "CLNT"],
    20: ["SESS", "CLNT"],
    27: ["CLNT", "APIT"],
    46: ["CLNT", "CONF"],
    47: ["SESS", "CLNT"],
    65: ["INFO"],
    68: ["CLNT", "SESS"],
    70: ["ATHZ", "APIT"],
}

WSTG_CATEGORY_NAMES = {
    "INFO": "Information Gathering",
    "CONF": "Configuration and Deployment Management",
    "IDNT": "Identity Management",
    "ATHN": "Authentication Testing",
    "ATHZ": "Authorization Testing",
    "SESS": "Session Management Testing",
    "INJT": "Injection Testing",
    "ERRH": "Error Handling",
    "CRYP": "Cryptography",
    "BUSL": "Business Logic Testing",
    "CLNT": "Client-side Testing",
    "APIT": "API Testing",
    "WASM": "WebAssembly Testing",
}


def map_checklist_to_wstg(checklist_id: int) -> dict[str, Any]:
    codes = CHECKLIST_TO_WSTG.get(int(checklist_id), [])
    return {
        "ok": True,
        "checklist_id": int(checklist_id),
        "wstg_categories": [
            {"code": c, "name": WSTG_CATEGORY_NAMES.get(c, c)} for c in codes
        ],
    }


def next_practice_item(completed_ids: list[int] | None = None) -> dict[str, Any]:
    done = {int(x) for x in (completed_ids or [])}
    items = checklist_items()
    # Prefer week order then id
    items_sorted = sorted(
        items,
        key=lambda i: (int(i.get("week") or 99), int(i.get("id") or 0)),
    )
    for item in items_sorted:
        try:
            iid = int(item["id"])
        except (KeyError, TypeError, ValueError):
            continue
        if iid not in done:
            mapping = map_checklist_to_wstg(iid)
            return {
                "ok": True,
                "item": item,
                "wstg_categories": mapping["wstg_categories"],
            }
    return {"ok": True, "item": None, "note": "All listed checklist items completed"}
