"""Shared response envelopes for CLI/MCP (no protocol dependency)."""

from __future__ import annotations

from typing import Any

from ..core.evidence import redact_secrets

_SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "password",
        "passwd",
        "token",
        "secret",
        "api_key",
        "apikey",
        "cookie",
        "set-cookie",
        "credentials",
        "auth_token",
        "access_token",
        "refresh_token",
        "private_key",
    }
)


def ok(**payload: Any) -> dict[str, Any]:
    return redact_payload({"success": True, "ok": True, **payload})


def err(code: str, detail: str = "", **payload: Any) -> dict[str, Any]:
    return redact_payload(
        {"success": False, "ok": False, "error": code, "detail": detail, **payload}
    )


def unsupported(capability: str, detail: str = "") -> dict[str, Any]:
    return err(
        "unsupported",
        detail or f"{capability} is not supported by this Security Coach build",
        capability=capability,
        warnings=["Do not invent results for unsupported capabilities"],
    )


def paginate(items: list[Any], *, offset: int = 0, limit: int = 50) -> dict[str, Any]:
    offset = max(0, int(offset))
    limit = max(1, min(int(limit), 200))
    slice_ = items[offset : offset + limit]
    return {
        "offset": offset,
        "limit": limit,
        "returned": len(slice_),
        "total": len(items),
        "items": slice_,
        "has_more": offset + len(slice_) < len(items),
    }


def redact_payload(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            lk = str(k).lower().replace("-", "_")
            if lk in _SENSITIVE_KEYS or any(
                s in lk for s in ("password", "secret", "token", "authorization")
            ):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_payload(v)
        return out
    if isinstance(obj, list):
        return [redact_payload(x) for x in obj]
    if isinstance(obj, str):
        return redact_secrets(obj)
    return obj
