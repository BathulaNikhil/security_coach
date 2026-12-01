"""Browser navigation / subresource scope gate — reuses ScopeGuard."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin, urlparse

from security_coach.scope import ScopeError, assert_in_scope

# Cloud metadata / link-local blocked by assert_in_scope; reinforce common browser escapes.
_BLOCKED_SCHEMES = frozenset({"file", "javascript", "data", "vbscript", "blob"})


def validate_browser_navigation(url: str, *, base_url: str | None = None) -> dict[str, Any]:
    """Validate a navigation or subresource URL. Raises ScopeError on denial."""
    raw = (url or "").strip()
    if not raw:
        raise ScopeError("empty_browser_url")
    if base_url:
        raw = urljoin(base_url, raw)
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme in _BLOCKED_SCHEMES:
        raise ScopeError(f"blocked_browser_scheme:{scheme or 'empty'}")
    if scheme and scheme not in {"http", "https"}:
        raise ScopeError(f"unsupported_browser_scheme:{scheme}")
    decision = assert_in_scope(raw)
    return {
        "ok": True,
        "url": raw,
        "host": parsed.hostname,
        "allowed_ips": list(getattr(decision, "allowed_ips", []) or [])[:16],
    }


def filter_in_scope_urls(urls: list[str], *, base_url: str, limit: int = 40) -> list[str]:
    out: list[str] = []
    for u in urls:
        if len(out) >= limit:
            break
        try:
            validate_browser_navigation(u, base_url=base_url)
            out.append(urljoin(base_url, u))
        except ScopeError:
            continue
    return out
