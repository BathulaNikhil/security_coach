"""Safe WASM metadata helpers — never instantiate or execute modules."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

from .safety import validate_browser_navigation
from ..probes.http import scoped_request
from ..scope import ScopeError


def peek_wasm_artifact(url: str, *, base_url: str) -> dict[str, Any]:
    """In-scope HEAD/GET metadata for a .wasm URL — no instantiation or section parse."""
    absolute = urljoin(base_url, url)
    try:
        validate_browser_navigation(absolute, base_url=base_url)
    except ScopeError as exc:
        return {"ok": False, "error": "scope_denied", "detail": str(exc)[:160], "url": absolute[:200]}
    try:
        head = scoped_request(
            absolute,
            method="HEAD",
            max_body_bytes=0,
            allow_methods=("GET", "HEAD"),
        )
        if not head.get("ok"):
            head = scoped_request(
                absolute,
                method="GET",
                max_body_bytes=32,
                allow_methods=("GET", "HEAD"),
            )
    except ScopeError as exc:
        return {"ok": False, "error": "scope_denied", "detail": str(exc)[:160], "url": absolute[:200]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": "fetch_failed", "detail": str(exc)[:160], "url": absolute[:200]}

    ctype = str(head.get("content_type") or "").lower()
    looks_wasm = "wasm" in ctype or absolute.lower().endswith(".wasm")
    return {
        "ok": bool(head.get("ok")),
        "url": absolute[:200],
        "status": head.get("status"),
        "content_type": head.get("content_type"),
        "looks_wasm": looks_wasm,
        "limitation": (
            "Metadata only — no WASM instantiation, no import/export parse, "
            "no memory inspection, no exploitability claims"
        ),
    }
