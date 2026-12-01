"""Privacy-safe support diagnostics for Beta pilots — local file only."""

from __future__ import annotations

import json
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from security_coach.core.evidence import redact_secrets


def _bundle_dir() -> Path:
    env = os.environ.get("SECURITY_COACH_SUPPORT_DIR", "").strip()
    if env:
        root = Path(env).expanduser().resolve()
    else:
        from security_coach.config import default_db_path

        root = default_db_path().parent / "support_bundles"
    root.mkdir(parents=True, exist_ok=True)
    return root


def build_support_bundle(
    *,
    assessment_id: str | None = None,
    include_assessment_summary: bool = True,
    note: str = "",
) -> dict[str, Any]:
    """
    Collect non-secret diagnostics for support.

    Excludes: credentials, tokens, raw evidence bodies, full finding dumps with secrets.
    """
    from security_coach import __version__
    from security_coach.backup import integrity_check
    from security_coach.catalog_validate import validate_catalogs
    from security_coach.config import load_config
    from security_coach.storage.migrations import SCHEMA_VERSION

    cfg = load_config()
    cat = validate_catalogs()
    db = integrity_check(path=cfg.db_path)

    assessment_block: dict[str, Any] | None = None
    if assessment_id and include_assessment_summary:
        from security_coach.store import get_assessment

        a = get_assessment(assessment_id)
        if a:
            summary = a.to_dict().get("summary") or {}
            assessment_block = {
                "assessment_id": a.id,
                "target_host_only": _host_only(a.target_url),
                "authorized_by": redact_secrets(a.authorized_by or "")[:80],
                "created_at": a.created_at,
                "risk_score": a.risk_score,
                "summary": summary,
                "finding_count": len(a.findings),
                "status_histogram": _status_hist(a.findings),
                "secured_badge": ((a.meta or {}).get("secured") or {}).get("badge"),
                "note": "Finding details and evidence omitted from support bundles",
            }

    bundle = {
        "bundle_id": str(uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "package_version": __version__,
        "schema_version": SCHEMA_VERSION,
        "python": sys.version.split()[0],
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
        },
        "config_public": cfg.to_public_dict(),
        "catalog_ok": bool(cat.get("ok")),
        "catalog_totals": {
            "checklist_70": cat.get("checklist_70"),
            "wstg_136": cat.get("wstg_136"),
            "total_206": cat.get("total_206"),
            "probes": cat.get("probes"),
        },
        "database": {
            "ok": bool(db.get("ok") or db.get("error") == "db_missing"),
            "integrity_check": db.get("integrity_check") or db.get("error"),
            "path_basename": Path(str(db.get("path") or cfg.db_path)).name,
        },
        "assessment": assessment_block,
        "operator_note": redact_secrets(note or "")[:500],
        "privacy": {
            "local_only": True,
            "transmitted": False,
            "secrets_redacted": True,
            "excludes": [
                "credentials",
                "tokens",
                "raw_evidence",
                "patch_diffs",
                "full_finding_bodies",
            ],
        },
        "repro_hints": [
            "security-coach doctor",
            "security-coach catalog validate",
            "security-coach db integrity",
            "Reproduce with fixtures under tests/fixtures/ or examples/demo_apps/",
        ],
    }
    path = _bundle_dir() / f"support-{bundle['bundle_id']}.json"
    path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return {"ok": True, "path": str(path), "bundle": bundle}


def _host_only(url: str) -> str:
    from urllib.parse import urlparse

    try:
        p = urlparse(url or "")
        return p.hostname or ("repo" if str(url).startswith("repo://") else "unknown")
    except Exception:  # noqa: BLE001
        return "unknown"


def _status_hist(findings: list[Any]) -> dict[str, int]:
    hist: dict[str, int] = {}
    for f in findings:
        key = getattr(getattr(f, "status", None), "value", None) or str(getattr(f, "status", "?"))
        hist[key] = hist.get(key, 0) + 1
    return hist
