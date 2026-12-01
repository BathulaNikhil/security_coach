"""CRUD persistence for Phase 1 SQLite schema (projects, assessments_v2, …)."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from uuid import uuid4

from security_coach.core.evidence import EvidenceRecord
from security_coach.core.findings import CanonicalFinding
from security_coach.core.lifecycle import AssessmentRecord
from security_coach.models import Severity

from .migrations import migrate


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _dumps(value: Any) -> str:
    return json.dumps(value if value is not None else {}, separators=(",", ":"), sort_keys=True)


def _loads(raw: str | None, default: Any) -> Any:
    if raw is None or raw == "":
        return default
    return json.loads(raw)


class Persistence:
    """Transactional SQLite access for Phase 1 tables.

    Does not replace legacy ``store.save_assessment`` / ``get_assessment``.
    """

    def __init__(self, path: Path | str | None = None, conn: sqlite3.Connection | None = None):
        self._path = Path(path) if path is not None else None
        self._owns_conn = conn is None
        self._conn = conn
        if self._conn is not None:
            migrate(self._conn)

    def connect(self) -> sqlite3.Connection:
        if self._conn is not None:
            self._conn.execute("PRAGMA foreign_keys=ON")
            return self._conn
        if self._path is None:
            from security_coach.store import db_path

            self._path = db_path()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self._path))
        self._conn.row_factory = sqlite3.Row
        migrate(self._conn)
        return self._conn

    def close(self) -> None:
        if self._conn is not None and self._owns_conn:
            self._conn.close()
        self._conn = None

    def __enter__(self) -> Persistence:
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    @property
    def conn(self) -> sqlite3.Connection:
        return self.connect()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    # --- projects ---------------------------------------------------------

    def create_project(
        self,
        *,
        name: str,
        project_id: str | None = None,
        meta: dict[str, Any] | None = None,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        row = {
            "id": project_id or str(uuid4()),
            "name": name,
            "created_at": created_at or _now(),
            "meta": meta or {},
        }
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO projects (id, name, created_at, meta)
                VALUES (?, ?, ?, ?)
                """,
                (row["id"], row["name"], row["created_at"], _dumps(row["meta"])),
            )
        return row

    def get_project(self, project_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT id, name, created_at, meta FROM projects WHERE id = ?",
            (project_id,),
        ).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "created_at": row["created_at"],
            "meta": _loads(row["meta"], {}),
        }

    def list_projects(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT id, name, created_at, meta FROM projects
            ORDER BY created_at DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [
            {
                "id": r["id"],
                "name": r["name"],
                "created_at": r["created_at"],
                "meta": _loads(r["meta"], {}),
            }
            for r in rows
        ]

    def update_project(
        self,
        project_id: str,
        *,
        name: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        current = self.get_project(project_id)
        if not current:
            return None
        if name is not None:
            current["name"] = name
        if meta is not None:
            current["meta"] = meta
        with self.transaction() as conn:
            conn.execute(
                "UPDATE projects SET name = ?, meta = ? WHERE id = ?",
                (current["name"], _dumps(current["meta"]), project_id),
            )
        return current

    # --- assessments_v2 ---------------------------------------------------

    def save_assessment_record(self, record: AssessmentRecord) -> None:
        d = record.to_dict()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO assessments_v2 (
                  id, project_id, mode, target_metadata, scope,
                  catalog_version, engine_version, started_at, completed_at,
                  phase, execution_summary, result_summary, legacy_assessment_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    d["id"],
                    d["project_id"],
                    d["mode"],
                    _dumps(d.get("target_metadata") or {}),
                    _dumps(d.get("scope") or {}),
                    d["catalog_version"],
                    d["engine_version"],
                    d["started_at"],
                    d.get("completed_at"),
                    d["phase"],
                    _dumps(d.get("execution_summary") or {}),
                    _dumps(d.get("result_summary") or {}),
                    d.get("legacy_assessment_id"),
                ),
            )

    def get_assessment_record(self, assessment_id: str) -> AssessmentRecord | None:
        row = self.conn.execute(
            "SELECT * FROM assessments_v2 WHERE id = ?", (assessment_id,)
        ).fetchone()
        if not row:
            return None
        return AssessmentRecord.from_dict(
            {
                "id": row["id"],
                "project_id": row["project_id"],
                "mode": row["mode"],
                "target_metadata": _loads(row["target_metadata"], {}),
                "scope": _loads(row["scope"], {}),
                "catalog_version": row["catalog_version"],
                "engine_version": row["engine_version"],
                "started_at": row["started_at"],
                "completed_at": row["completed_at"],
                "phase": row["phase"],
                "execution_summary": _loads(row["execution_summary"], {}),
                "result_summary": _loads(row["result_summary"], {}),
                "legacy_assessment_id": row["legacy_assessment_id"],
            }
        )

    def list_assessment_records(
        self, *, project_id: str | None = None, limit: int = 50
    ) -> list[AssessmentRecord]:
        if project_id:
            rows = self.conn.execute(
                """
                SELECT * FROM assessments_v2
                WHERE project_id = ?
                ORDER BY started_at DESC LIMIT ?
                """,
                (project_id, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT * FROM assessments_v2
                ORDER BY started_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        out: list[AssessmentRecord] = []
        for row in rows:
            out.append(
                AssessmentRecord.from_dict(
                    {
                        "id": row["id"],
                        "project_id": row["project_id"],
                        "mode": row["mode"],
                        "target_metadata": _loads(row["target_metadata"], {}),
                        "scope": _loads(row["scope"], {}),
                        "catalog_version": row["catalog_version"],
                        "engine_version": row["engine_version"],
                        "started_at": row["started_at"],
                        "completed_at": row["completed_at"],
                        "phase": row["phase"],
                        "execution_summary": _loads(row["execution_summary"], {}),
                        "result_summary": _loads(row["result_summary"], {}),
                        "legacy_assessment_id": row["legacy_assessment_id"],
                    }
                )
            )
        return out

    # --- findings_v2 ------------------------------------------------------

    def save_finding(self, assessment_id: str, finding: CanonicalFinding) -> None:
        d = finding.to_dict()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO findings_v2 (
                  finding_id, assessment_id, rule_id, source_engine, control_ids,
                  severity, confidence, title, description, evidence_ids,
                  attack_path, remediation_id, file_path, line_start, line_end,
                  verification_status, legacy_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    d["finding_id"],
                    assessment_id,
                    d["rule_id"],
                    d["source_engine"],
                    _dumps(d.get("control_ids") or {}),
                    d["severity"]
                    if isinstance(d["severity"], str)
                    else Severity(d["severity"]).value,
                    d["confidence"],
                    d["title"],
                    d.get("description") or "",
                    _dumps(d.get("evidence_ids") or []),
                    _dumps(d["attack_path"]) if d.get("attack_path") is not None else None,
                    d.get("remediation_id"),
                    d.get("file_path"),
                    d.get("line_start"),
                    d.get("line_end"),
                    d.get("verification_status") or "unverified",
                    d.get("status") or d.get("legacy_status"),
                ),
            )

    def save_findings(self, assessment_id: str, findings: list[CanonicalFinding]) -> None:
        with self.transaction() as conn:
            for finding in findings:
                d = finding.to_dict()
                conn.execute(
                    """
                    INSERT OR REPLACE INTO findings_v2 (
                      finding_id, assessment_id, rule_id, source_engine, control_ids,
                      severity, confidence, title, description, evidence_ids,
                      attack_path, remediation_id, file_path, line_start, line_end,
                      verification_status, legacy_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        d["finding_id"],
                        assessment_id,
                        d["rule_id"],
                        d["source_engine"],
                        _dumps(d.get("control_ids") or {}),
                        d["severity"]
                        if isinstance(d["severity"], str)
                        else Severity(d["severity"]).value,
                        d["confidence"],
                        d["title"],
                        d.get("description") or "",
                        _dumps(d.get("evidence_ids") or []),
                        _dumps(d["attack_path"])
                        if d.get("attack_path") is not None
                        else None,
                        d.get("remediation_id"),
                        d.get("file_path"),
                        d.get("line_start"),
                        d.get("line_end"),
                        d.get("verification_status") or "unverified",
                        d.get("status") or d.get("legacy_status"),
                    ),
                )

    def get_findings(self, assessment_id: str) -> list[CanonicalFinding]:
        rows = self.conn.execute(
            """
            SELECT * FROM findings_v2
            WHERE assessment_id = ?
            ORDER BY rule_id
            """,
            (assessment_id,),
        ).fetchall()
        return [self._row_to_finding(r) for r in rows]

    def get_finding(self, finding_id: str) -> CanonicalFinding | None:
        row = self.conn.execute(
            "SELECT * FROM findings_v2 WHERE finding_id = ?", (finding_id,)
        ).fetchone()
        if not row:
            return None
        return self._row_to_finding(row)

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> CanonicalFinding:
        attack_raw = row["attack_path"]
        return CanonicalFinding.from_dict(
            {
                "finding_id": row["finding_id"],
                "rule_id": row["rule_id"],
                "source_engine": row["source_engine"],
                "control_ids": _loads(row["control_ids"], {"checklist": [], "wstg": []}),
                "severity": row["severity"],
                "confidence": row["confidence"],
                "title": row["title"],
                "description": row["description"],
                "evidence_ids": _loads(row["evidence_ids"], []),
                "attack_path": _loads(attack_raw, None) if attack_raw else None,
                "remediation_id": row["remediation_id"],
                "file_path": row["file_path"],
                "line_start": row["line_start"],
                "line_end": row["line_end"],
                "verification_status": row["verification_status"],
                "status": row["legacy_status"],
                "legacy_status": row["legacy_status"],
            }
        )

    # --- evidence ---------------------------------------------------------

    def save_evidence(self, record: EvidenceRecord) -> None:
        d = record.to_dict()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO evidence (
                  evidence_id, assessment_id, association, source, collected_at,
                  evidence_type, content_redacted, integrity_hash, freshness,
                  verification_status, meta
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    d["evidence_id"],
                    d["assessment_id"],
                    d["association"],
                    d["source"],
                    d["collected_at"],
                    d["evidence_type"],
                    d["content_redacted"],
                    d["integrity_hash"],
                    d.get("freshness") or "fresh",
                    d.get("verification_status") or "unverified",
                    _dumps(d.get("meta") or {}),
                ),
            )

    def save_evidence_many(self, records: list[EvidenceRecord]) -> None:
        with self.transaction() as conn:
            for record in records:
                d = record.to_dict()
                conn.execute(
                    """
                    INSERT OR REPLACE INTO evidence (
                      evidence_id, assessment_id, association, source, collected_at,
                      evidence_type, content_redacted, integrity_hash, freshness,
                      verification_status, meta
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        d["evidence_id"],
                        d["assessment_id"],
                        d["association"],
                        d["source"],
                        d["collected_at"],
                        d["evidence_type"],
                        d["content_redacted"],
                        d["integrity_hash"],
                        d.get("freshness") or "fresh",
                        d.get("verification_status") or "unverified",
                        _dumps(d.get("meta") or {}),
                    ),
                )

    def get_evidence(self, assessment_id: str) -> list[EvidenceRecord]:
        rows = self.conn.execute(
            """
            SELECT * FROM evidence
            WHERE assessment_id = ?
            ORDER BY collected_at
            """,
            (assessment_id,),
        ).fetchall()
        return [self._row_to_evidence(r) for r in rows]

    def get_evidence_by_id(self, evidence_id: str) -> EvidenceRecord | None:
        row = self.conn.execute(
            "SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,)
        ).fetchone()
        if not row:
            return None
        return self._row_to_evidence(row)

    def get_evidence_by_association(self, association: str) -> list[EvidenceRecord]:
        rows = self.conn.execute(
            """
            SELECT * FROM evidence
            WHERE association = ?
            ORDER BY collected_at
            """,
            (association,),
        ).fetchall()
        return [self._row_to_evidence(r) for r in rows]

    @staticmethod
    def _row_to_evidence(row: sqlite3.Row) -> EvidenceRecord:
        return EvidenceRecord.from_dict(
            {
                "evidence_id": row["evidence_id"],
                "assessment_id": row["assessment_id"],
                "association": row["association"],
                "source": row["source"],
                "collected_at": row["collected_at"],
                "evidence_type": row["evidence_type"],
                "content_redacted": row["content_redacted"],
                "integrity_hash": row["integrity_hash"],
                "freshness": row["freshness"],
                "verification_status": row["verification_status"],
                "meta": _loads(row["meta"], {}),
            }
        )

    # --- remediation_rows -------------------------------------------------

    def save_remediation_row(
        self,
        *,
        assessment_id: str,
        finding_id: str | None = None,
        remediation_id: str | None = None,
        rule_id: str | None = None,
        status: str = "open",
        guidance: str = "",
        notes: str = "",
        meta: dict[str, Any] | None = None,
        row_id: str | None = None,
    ) -> dict[str, Any]:
        now = _now()
        row = {
            "id": row_id or str(uuid4()),
            "assessment_id": assessment_id,
            "finding_id": finding_id,
            "remediation_id": remediation_id,
            "rule_id": rule_id,
            "status": status,
            "guidance": guidance,
            "notes": notes,
            "created_at": now,
            "updated_at": now,
            "meta": meta or {},
        }
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO remediation_rows (
                  id, assessment_id, finding_id, remediation_id, rule_id,
                  status, guidance, notes, created_at, updated_at, meta
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["id"],
                    row["assessment_id"],
                    row["finding_id"],
                    row["remediation_id"],
                    row["rule_id"],
                    row["status"],
                    row["guidance"],
                    row["notes"],
                    row["created_at"],
                    row["updated_at"],
                    _dumps(row["meta"]),
                ),
            )
        return row

    def list_remediation_rows(
        self, *, assessment_id: str | None = None, limit: int = 200
    ) -> list[dict[str, Any]]:
        if assessment_id:
            rows = self.conn.execute(
                """
                SELECT * FROM remediation_rows
                WHERE assessment_id = ?
                ORDER BY updated_at DESC LIMIT ?
                """,
                (assessment_id, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT * FROM remediation_rows
                ORDER BY updated_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [self._row_to_remediation(r) for r in rows]

    @staticmethod
    def _row_to_remediation(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "assessment_id": row["assessment_id"],
            "finding_id": row["finding_id"],
            "remediation_id": row["remediation_id"],
            "rule_id": row["rule_id"],
            "status": row["status"],
            "guidance": row["guidance"],
            "notes": row["notes"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "meta": _loads(row["meta"], {}),
        }

    # --- verification_events ----------------------------------------------

    def add_verification_event(
        self,
        *,
        assessment_id: str,
        event_type: str,
        status: str,
        finding_id: str | None = None,
        detail: str = "",
        meta: dict[str, Any] | None = None,
        event_id: str | None = None,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        row = {
            "id": event_id or str(uuid4()),
            "assessment_id": assessment_id,
            "finding_id": finding_id,
            "event_type": event_type,
            "status": status,
            "detail": detail,
            "created_at": created_at or _now(),
            "meta": meta or {},
        }
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO verification_events (
                  id, assessment_id, finding_id, event_type, status,
                  detail, created_at, meta
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["id"],
                    row["assessment_id"],
                    row["finding_id"],
                    row["event_type"],
                    row["status"],
                    row["detail"],
                    row["created_at"],
                    _dumps(row["meta"]),
                ),
            )
        return row

    def list_verification_events(
        self, *, assessment_id: str, limit: int = 200
    ) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT * FROM verification_events
            WHERE assessment_id = ?
            ORDER BY created_at DESC LIMIT ?
            """,
            (assessment_id, limit),
        ).fetchall()
        return [
            {
                "id": r["id"],
                "assessment_id": r["assessment_id"],
                "finding_id": r["finding_id"],
                "event_type": r["event_type"],
                "status": r["status"],
                "detail": r["detail"],
                "created_at": r["created_at"],
                "meta": _loads(r["meta"], {}),
            }
            for r in rows
        ]

    # --- assessment_history -----------------------------------------------

    def add_history_event(
        self,
        *,
        assessment_id: str,
        to_phase: str,
        from_phase: str | None = None,
        reason: str = "",
        payload: dict[str, Any] | None = None,
        event_id: str | None = None,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        row = {
            "id": event_id or str(uuid4()),
            "assessment_id": assessment_id,
            "from_phase": from_phase,
            "to_phase": to_phase,
            "reason": reason,
            "created_at": created_at or _now(),
            "payload": payload or {},
        }
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO assessment_history (
                  id, assessment_id, from_phase, to_phase, reason, created_at, payload
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["id"],
                    row["assessment_id"],
                    row["from_phase"],
                    row["to_phase"],
                    row["reason"],
                    row["created_at"],
                    _dumps(row["payload"]),
                ),
            )
        return row

    def list_history(
        self, *, assessment_id: str, limit: int = 200
    ) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT * FROM assessment_history
            WHERE assessment_id = ?
            ORDER BY created_at ASC LIMIT ?
            """,
            (assessment_id, limit),
        ).fetchall()
        return [
            {
                "id": r["id"],
                "assessment_id": r["assessment_id"],
                "from_phase": r["from_phase"],
                "to_phase": r["to_phase"],
                "reason": r["reason"],
                "created_at": r["created_at"],
                "payload": _loads(r["payload"], {}),
            }
            for r in rows
        ]

    # --- audit_events -----------------------------------------------------

    def add_audit_event(
        self,
        *,
        action: str,
        outcome: str,
        actor: str | None = None,
        target_type: str | None = None,
        target_id: str | None = None,
        detail: dict[str, Any] | None = None,
        event_id: str | None = None,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        row = {
            "id": event_id or str(uuid4()),
            "action": action,
            "actor": actor,
            "target_type": target_type,
            "target_id": target_id,
            "outcome": outcome,
            "detail": detail or {},
            "created_at": created_at or _now(),
        }
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO audit_events (
                  id, action, actor, target_type, target_id, outcome, detail, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["id"],
                    row["action"],
                    row["actor"],
                    row["target_type"],
                    row["target_id"],
                    row["outcome"],
                    _dumps(row["detail"]),
                    row["created_at"],
                ),
            )
        return row

    def list_audit_events(
        self,
        *,
        target_type: str | None = None,
        target_id: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        if target_type and target_id:
            rows = self.conn.execute(
                """
                SELECT * FROM audit_events
                WHERE target_type = ? AND target_id = ?
                ORDER BY created_at DESC LIMIT ?
                """,
                (target_type, target_id, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT * FROM audit_events
                ORDER BY created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "action": r["action"],
                "actor": r["actor"],
                "target_type": r["target_type"],
                "target_id": r["target_id"],
                "outcome": r["outcome"],
                "detail": _loads(r["detail"], {}),
                "created_at": r["created_at"],
            }
            for r in rows
        ]
