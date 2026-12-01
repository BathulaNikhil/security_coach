"""Stable finding fingerprints across line-number drift."""

from __future__ import annotations

import hashlib
import re
from typing import Any


def _norm_snippet(text: str) -> str:
    t = re.sub(r"\s+", " ", (text or "").strip())
    return t[:120]


def finding_fingerprint(
    *,
    rule_id: str,
    rel_path: str,
    snippet: str = "",
    extra: str = "",
) -> str:
    """
    Identity ignores exact line numbers so moved code stays the same finding.
    """
    base = f"{rule_id}|{rel_path.replace(chr(92), '/')}|{_norm_snippet(snippet)}|{extra}"
    return hashlib.sha256(base.encode("utf-8")).hexdigest()[:24]


def attach_fingerprint(finding_dict: dict[str, Any]) -> dict[str, Any]:
    ev = finding_dict.get("evidence") or {}
    if not isinstance(ev, dict):
        ev = {}
    if "fingerprint" not in ev:
        ev["fingerprint"] = finding_fingerprint(
            rule_id=str(finding_dict.get("check_id") or finding_dict.get("rule_id") or ""),
            rel_path=str(ev.get("path") or finding_dict.get("file_path") or ""),
            snippet=str(ev.get("snippet_redacted") or ev.get("marker") or finding_dict.get("detail") or ""),
        )
        finding_dict["evidence"] = ev
    return finding_dict
