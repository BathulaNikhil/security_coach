"""Load OpenAPI inventory into assessment context (lazy, secret-free)."""

from __future__ import annotations

from typing import Any

from .inventory import build_operation_inventory
from .parser import OpenAPIParseError, load_openapi_document


def load_inventory_for_ctx(ctx: Any) -> dict[str, Any]:
    """
    Return inventory dict or error payload.

    Sources (first wins):
    - ctx.openapi_inventory (preloaded)
    - ctx.openapi_path / auth_config['openapi_path']
    - auth_config['openapi'] inline dict
    """
    existing = getattr(ctx, "openapi_inventory", None)
    if isinstance(existing, dict) and existing.get("operations") is not None:
        return existing
    auth = getattr(ctx, "auth_config", None) or {}
    path = getattr(ctx, "openapi_path", None) or auth.get("openapi_path")
    inline = auth.get("openapi")
    try:
        if isinstance(inline, dict):
            doc = load_openapi_document(inline)
        elif path:
            doc = load_openapi_document(str(path))
        else:
            return {
                "ok": False,
                "error": "missing_openapi",
                "detail": "Provide --openapi path or auth_config.openapi_path",
            }
        inv = build_operation_inventory(doc)
        inv["ok"] = True
        ctx.openapi_inventory = inv
        return inv
    except OpenAPIParseError as exc:
        return {"ok": False, "error": "openapi_parse_error", "detail": str(exc)}
    except OSError as exc:
        return {"ok": False, "error": "openapi_io_error", "detail": str(exc)}


def fill_path_template(path: str, values: dict[str, str]) -> str:
    out = path
    for key, val in values.items():
        out = out.replace("{" + key + "}", str(val))
    return out


def pick_ops(inventory: dict[str, Any], *, predicate) -> list[dict[str, Any]]:
    ops = inventory.get("operations") or []
    return [o for o in ops if isinstance(o, dict) and predicate(o)][:20]
