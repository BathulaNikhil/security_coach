"""SQLite persistence for assessments."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from .models import Assessment, Finding, Severity, Status


def db_path() -> Path:
    """Resolve SQLite path (env override, else checkout ``var/``, else ``~/.security-coach/``)."""
    from .config import default_db_path

    path = default_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def connect(path: Path | None = None) -> sqlite3.Connection:
    p = path or db_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS assessments (
          id TEXT PRIMARY KEY,
          target_url TEXT NOT NULL,
          authorized_by TEXT NOT NULL,
          created_at TEXT NOT NULL,
          risk_score INTEGER NOT NULL,
          payload TEXT NOT NULL
        )
        """
    )
    conn.commit()
    # Phase 1 schema (projects, findings_v2, evidence, …) — keeps legacy table
    from .storage.migrations import migrate

    migrate(conn)
    return conn


def persistence(path: Path | None = None):
    """Return a Persistence facade over the shared DB."""
    from .storage.repository import Persistence

    return Persistence(connect(path))


def save_assessment(assessment: Assessment, path: Path | None = None) -> None:
    assessment.compute_risk()
    payload = json.dumps(assessment.to_dict())
    with connect(path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO assessments
              (id, target_url, authorized_by, created_at, risk_score, payload)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                assessment.id,
                assessment.target_url,
                assessment.authorized_by,
                assessment.created_at,
                assessment.risk_score,
                payload,
            ),
        )
        conn.commit()


def get_assessment(assessment_id: str, path: Path | None = None) -> Assessment | None:
    with connect(path) as conn:
        row = conn.execute(
            "SELECT payload FROM assessments WHERE id = ?", (assessment_id,)
        ).fetchone()
    if not row:
        return None
    return assessment_from_dict(json.loads(row["payload"]))


def list_assessments(limit: int = 50, path: Path | None = None) -> list[dict[str, Any]]:
    with connect(path) as conn:
        rows = conn.execute(
            """
            SELECT id, target_url, authorized_by, created_at, risk_score
            FROM assessments
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def assessment_from_dict(data: dict[str, Any]) -> Assessment:
    findings = []
    for f in data.get("findings") or []:
        sev_raw = f.get("severity") or "info"
        try:
            severity = Severity(sev_raw)
        except ValueError:
            severity = Severity.INFO
        try:
            status = Status(f["status"])
        except ValueError:
            status = Status.ERROR
        findings.append(
            Finding(
                check_id=f["check_id"],
                title=f["title"],
                status=status,
                severity=severity,
                evidence=f.get("evidence") or {},
                checklist_ids=list(f.get("checklist_ids") or []),
                wstg_ids=list(f.get("wstg_ids") or []),
                remediation_id=f.get("remediation_id"),
                detail=f.get("detail") or "",
                execution_mode=f.get("execution_mode") or "automated",
                affected=f.get("affected") or "",
                remediation=f.get("remediation") or "",
                verification=f.get("verification") or "",
            )
        )
    return Assessment(
        id=data["id"],
        target_url=data["target_url"],
        authorized_by=data["authorized_by"],
        created_at=data["created_at"],
        findings=findings,
        risk_score=int(data.get("risk_score") or 0),
        stack=data.get("stack") or {},
        meta=data.get("meta") or {},
    )
