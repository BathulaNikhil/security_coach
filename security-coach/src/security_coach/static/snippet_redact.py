"""Redact secret-like spans before storing static evidence snippets."""

from __future__ import annotations

import re

_AWS = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_SK_LIVE = re.compile(r"\bsk_live_[A-Za-z0-9]+\b")
_ASSIGN = re.compile(
    r"""(?i)\b(api[_-]?key|apikey|password|secret|token|passwd)\b\s*[=:]\s*(['\"]?)([^\s'\"]{6,})\2"""
)
_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.S,
)


def redact_snippet(text: str, *, limit: int = 160) -> str:
    """Return a truncated snippet with common secret shapes replaced."""
    s = text or ""
    s = _PEM.sub("[REDACTED_PEM]", s)
    s = _AWS.sub("AKIA****************", s)
    s = _SK_LIVE.sub("sk_live_***", s)

    def _sub_assign(m: re.Match[str]) -> str:
        quote = m.group(2) or ""
        return f"{m.group(1)}={quote}***{quote}"

    s = _ASSIGN.sub(_sub_assign, s)
    s = s.replace("\n", " ")
    return s[:limit]
