"""Local Beta feedback capture — never phones home; redacts secrets."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from security_coach.core.evidence import redact_secrets

ISSUE_CLASSES = (
    "false_positive",
    "false_negative",
    "crash",
    "ux",
    "docs",
    "performance",
    "security_concern",
    "other",
)


def classify_issue(text: str) -> str:
    low = (text or "").lower()
    rules = (
        ("false_positive", ("false positive", "fp", "noise", "overflag")),
        ("false_negative", ("false negative", "fn", "missed", "undetected")),
        ("crash", ("crash", "traceback", "exception", "segfault")),
        ("security_concern", ("ssrf", "leak", "secret", "bypass", "rce")),
        ("performance", ("slow", "hang", "timeout", "memory")),
        ("docs", ("docs", "readme", "unclear", "documentation")),
        ("ux", ("ux", "confusing", "cli", "help text")),
    )
    for label, needles in rules:
        if any(n in low for n in needles):
            return label
    return "other"


def _feedback_dir() -> Path:
    env = os.environ.get("SECURITY_COACH_FEEDBACK_DIR", "").strip()
    if env:
        root = Path(env).expanduser().resolve()
    else:
        from security_coach.config import default_db_path

        root = default_db_path().parent / "beta_feedback"
    root.mkdir(parents=True, exist_ok=True)
    return root


def record_feedback(
    *,
    summary: str,
    details: str = "",
    issue_class: str | None = None,
    assessment_id: str | None = None,
    command: str | None = None,
    operator: str = "beta",
    contact: str = "",
) -> dict[str, Any]:
    """Write a redacted local feedback JSON file. Does not transmit anywhere."""
    cls = (issue_class or "").strip().lower() or classify_issue(f"{summary}\n{details}")
    if cls not in ISSUE_CLASSES:
        cls = "other"
    record = {
        "feedback_id": str(uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "operator": redact_secrets(str(operator or "beta"))[:80],
        "issue_class": cls,
        "summary": redact_secrets(str(summary or ""))[:500],
        "details": redact_secrets(str(details or ""))[:4000],
        "assessment_id": (assessment_id or "")[:80] or None,
        "command": redact_secrets(str(command or ""))[:200] or None,
        "contact_redacted": bool(contact),
        "contact_hint": redact_secrets(str(contact))[:120] if contact else None,
        "privacy": {
            "local_only": True,
            "transmitted": False,
            "secrets_redacted": True,
            "note": "Share manually with maintainers if desired; no automatic upload",
        },
    }
    path = _feedback_dir() / f"{record['feedback_id']}.json"
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return {"ok": True, "path": str(path), "feedback": record}
