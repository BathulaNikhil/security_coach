"""Versioned SQLite schema migrations for Phase 1 persistence.

Legacy ``assessments`` (blob store in ``store.py``) is intentionally untouched.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

SCHEMA_VERSION = 4


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _applied_versions(conn: sqlite3.Connection) -> set[int]:
    rows = conn.execute("SELECT version FROM schema_migrations").fetchall()
    return {int(r[0]) for r in rows}


def _ensure_migrations_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
          version INTEGER PRIMARY KEY,
          applied_at TEXT NOT NULL
        )
        """
    )


def _migration_1(conn: sqlite3.Connection) -> None:
    """Projects, lifecycle assessments, findings, evidence, remediation, history, audit."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS projects (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          created_at TEXT NOT NULL,
          meta TEXT NOT NULL DEFAULT '{}'
        );

        CREATE TABLE IF NOT EXISTS assessments_v2 (
          id TEXT PRIMARY KEY,
          project_id TEXT NOT NULL,
          mode TEXT NOT NULL,
          target_metadata TEXT NOT NULL DEFAULT '{}',
          scope TEXT NOT NULL DEFAULT '{}',
          catalog_version TEXT NOT NULL,
          engine_version TEXT NOT NULL,
          started_at TEXT NOT NULL,
          completed_at TEXT,
          phase TEXT NOT NULL,
          execution_summary TEXT NOT NULL DEFAULT '{}',
          result_summary TEXT NOT NULL DEFAULT '{}',
          legacy_assessment_id TEXT,
          FOREIGN KEY (project_id) REFERENCES projects(id)
        );

        CREATE TABLE IF NOT EXISTS findings_v2 (
          finding_id TEXT PRIMARY KEY,
          assessment_id TEXT NOT NULL,
          rule_id TEXT NOT NULL,
          source_engine TEXT NOT NULL,
          control_ids TEXT NOT NULL DEFAULT '{}',
          severity TEXT NOT NULL,
          confidence TEXT NOT NULL,
          title TEXT NOT NULL,
          description TEXT NOT NULL DEFAULT '',
          evidence_ids TEXT NOT NULL DEFAULT '[]',
          attack_path TEXT,
          remediation_id TEXT,
          file_path TEXT,
          line_start INTEGER,
          line_end INTEGER,
          verification_status TEXT NOT NULL DEFAULT 'unverified',
          legacy_status TEXT,
          FOREIGN KEY (assessment_id) REFERENCES assessments_v2(id)
        );

        CREATE TABLE IF NOT EXISTS evidence (
          evidence_id TEXT PRIMARY KEY,
          assessment_id TEXT NOT NULL,
          association TEXT NOT NULL,
          source TEXT NOT NULL,
          collected_at TEXT NOT NULL,
          evidence_type TEXT NOT NULL,
          content_redacted TEXT NOT NULL,
          integrity_hash TEXT NOT NULL,
          freshness TEXT NOT NULL DEFAULT 'fresh',
          verification_status TEXT NOT NULL DEFAULT 'unverified',
          meta TEXT NOT NULL DEFAULT '{}',
          FOREIGN KEY (assessment_id) REFERENCES assessments_v2(id)
        );

        CREATE TABLE IF NOT EXISTS remediation_rows (
          id TEXT PRIMARY KEY,
          assessment_id TEXT NOT NULL,
          finding_id TEXT,
          remediation_id TEXT,
          rule_id TEXT,
          status TEXT NOT NULL DEFAULT 'open',
          guidance TEXT NOT NULL DEFAULT '',
          notes TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          meta TEXT NOT NULL DEFAULT '{}',
          FOREIGN KEY (assessment_id) REFERENCES assessments_v2(id),
          FOREIGN KEY (finding_id) REFERENCES findings_v2(finding_id)
        );

        CREATE TABLE IF NOT EXISTS verification_events (
          id TEXT PRIMARY KEY,
          assessment_id TEXT NOT NULL,
          finding_id TEXT,
          event_type TEXT NOT NULL,
          status TEXT NOT NULL,
          detail TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          meta TEXT NOT NULL DEFAULT '{}',
          FOREIGN KEY (assessment_id) REFERENCES assessments_v2(id),
          FOREIGN KEY (finding_id) REFERENCES findings_v2(finding_id)
        );

        CREATE TABLE IF NOT EXISTS assessment_history (
          id TEXT PRIMARY KEY,
          assessment_id TEXT NOT NULL,
          from_phase TEXT,
          to_phase TEXT NOT NULL,
          reason TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          payload TEXT NOT NULL DEFAULT '{}',
          FOREIGN KEY (assessment_id) REFERENCES assessments_v2(id)
        );

        CREATE TABLE IF NOT EXISTS audit_events (
          id TEXT PRIMARY KEY,
          action TEXT NOT NULL,
          actor TEXT,
          target_type TEXT,
          target_id TEXT,
          outcome TEXT NOT NULL,
          detail TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_assessments_v2_project_id
          ON assessments_v2(project_id);
        CREATE INDEX IF NOT EXISTS idx_findings_v2_assessment_id
          ON findings_v2(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_findings_v2_rule_id
          ON findings_v2(rule_id);
        CREATE INDEX IF NOT EXISTS idx_evidence_assessment_id
          ON evidence(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_evidence_association
          ON evidence(association);
        CREATE INDEX IF NOT EXISTS idx_remediation_assessment_id
          ON remediation_rows(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_remediation_finding_id
          ON remediation_rows(finding_id);
        CREATE INDEX IF NOT EXISTS idx_remediation_rule_id
          ON remediation_rows(rule_id);
        CREATE INDEX IF NOT EXISTS idx_verification_assessment_id
          ON verification_events(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_verification_finding_id
          ON verification_events(finding_id);
        CREATE INDEX IF NOT EXISTS idx_history_assessment_id
          ON assessment_history(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_audit_target
          ON audit_events(target_type, target_id);
        CREATE INDEX IF NOT EXISTS idx_audit_created_at
          ON audit_events(created_at);
        """
    )


def _migration_2(conn: sqlite3.Connection) -> None:
    """Control results + manual workflow indexes (non-destructive)."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS control_results (
          id TEXT PRIMARY KEY,
          assessment_id TEXT NOT NULL,
          control_id TEXT NOT NULL,
          result TEXT NOT NULL,
          automation_level TEXT NOT NULL,
          mapping_confidence TEXT NOT NULL,
          rationale TEXT NOT NULL DEFAULT '',
          evidence_refs TEXT NOT NULL DEFAULT '[]',
          limitations TEXT NOT NULL DEFAULT '[]',
          created_at TEXT NOT NULL,
          meta TEXT NOT NULL DEFAULT '{}',
          FOREIGN KEY (assessment_id) REFERENCES assessments_v2(id)
        );

        CREATE TABLE IF NOT EXISTS manual_workflow_events (
          id TEXT PRIMARY KEY,
          assessment_id TEXT NOT NULL,
          check_id TEXT NOT NULL,
          from_state TEXT,
          to_state TEXT NOT NULL,
          actor TEXT,
          reason TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          payload TEXT NOT NULL DEFAULT '{}',
          FOREIGN KEY (assessment_id) REFERENCES assessments_v2(id)
        );

        CREATE INDEX IF NOT EXISTS idx_control_results_assessment
          ON control_results(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_control_results_control
          ON control_results(control_id);
        CREATE INDEX IF NOT EXISTS idx_manual_workflow_assessment
          ON manual_workflow_events(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_manual_workflow_check
          ON manual_workflow_events(check_id);
        CREATE INDEX IF NOT EXISTS idx_findings_v2_control_ids
          ON findings_v2(control_ids);
        """
    )


def _migration_3(conn: sqlite3.Connection) -> None:
    """Risk intelligence snapshots and relationships (non-destructive)."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS risk_snapshots (
          snapshot_id TEXT PRIMARY KEY,
          assessment_id TEXT NOT NULL,
          scoring_model_version TEXT NOT NULL,
          created_at TEXT NOT NULL,
          summary TEXT NOT NULL DEFAULT '{}',
          payload TEXT NOT NULL DEFAULT '{}',
          FOREIGN KEY (assessment_id) REFERENCES assessments_v2(id)
        );

        CREATE TABLE IF NOT EXISTS risk_finding_scores (
          id TEXT PRIMARY KEY,
          snapshot_id TEXT NOT NULL,
          assessment_id TEXT NOT NULL,
          finding_id TEXT NOT NULL,
          final_score INTEGER NOT NULL,
          severity TEXT NOT NULL,
          confidence TEXT NOT NULL,
          rationale TEXT NOT NULL DEFAULT '',
          dimensions TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL,
          FOREIGN KEY (snapshot_id) REFERENCES risk_snapshots(snapshot_id)
        );

        CREATE TABLE IF NOT EXISTS risk_correlations (
          correlation_id TEXT PRIMARY KEY,
          snapshot_id TEXT NOT NULL,
          assessment_id TEXT NOT NULL,
          relationship_type TEXT NOT NULL,
          confidence TEXT NOT NULL,
          finding_ids TEXT NOT NULL,
          evidence_refs TEXT NOT NULL DEFAULT '[]',
          explanation TEXT NOT NULL DEFAULT '',
          method TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          FOREIGN KEY (snapshot_id) REFERENCES risk_snapshots(snapshot_id)
        );

        CREATE TABLE IF NOT EXISTS risk_duplicate_groups (
          group_id TEXT PRIMARY KEY,
          snapshot_id TEXT NOT NULL,
          assessment_id TEXT NOT NULL,
          canonical_finding_id TEXT NOT NULL,
          member_finding_ids TEXT NOT NULL,
          payload TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL,
          FOREIGN KEY (snapshot_id) REFERENCES risk_snapshots(snapshot_id)
        );

        CREATE TABLE IF NOT EXISTS risk_attack_paths (
          path_id TEXT PRIMARY KEY,
          snapshot_id TEXT NOT NULL,
          assessment_id TEXT NOT NULL,
          classification TEXT NOT NULL,
          confidence TEXT NOT NULL,
          finding_ids TEXT NOT NULL,
          payload TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL,
          FOREIGN KEY (snapshot_id) REFERENCES risk_snapshots(snapshot_id)
        );

        CREATE TABLE IF NOT EXISTS risk_remediation_priorities (
          id TEXT PRIMARY KEY,
          snapshot_id TEXT NOT NULL,
          assessment_id TEXT NOT NULL,
          finding_id TEXT NOT NULL,
          priority TEXT NOT NULL,
          priority_rank INTEGER NOT NULL,
          reason TEXT NOT NULL DEFAULT '',
          payload TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL,
          FOREIGN KEY (snapshot_id) REFERENCES risk_snapshots(snapshot_id)
        );

        CREATE INDEX IF NOT EXISTS idx_risk_snapshots_assessment
          ON risk_snapshots(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_risk_scores_assessment
          ON risk_finding_scores(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_risk_scores_finding
          ON risk_finding_scores(finding_id);
        CREATE INDEX IF NOT EXISTS idx_risk_corr_assessment
          ON risk_correlations(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_risk_paths_assessment
          ON risk_attack_paths(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_risk_prio_assessment
          ON risk_remediation_priorities(assessment_id);
        """
    )


def _migration_4(conn: sqlite3.Connection) -> None:
    """Verification runs and per-finding verification history (non-destructive)."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS verification_runs (
          verification_id TEXT PRIMARY KEY,
          assessment_id TEXT NOT NULL,
          created_at TEXT NOT NULL,
          reviewer TEXT,
          trigger TEXT NOT NULL DEFAULT 'manual',
          engines_run TEXT NOT NULL DEFAULT '[]',
          engines_skipped TEXT NOT NULL DEFAULT '[]',
          summary TEXT NOT NULL DEFAULT '{}',
          limitations TEXT NOT NULL DEFAULT '[]',
          payload TEXT NOT NULL DEFAULT '{}',
          FOREIGN KEY (assessment_id) REFERENCES assessments_v2(id)
        );

        CREATE TABLE IF NOT EXISTS finding_verification_state (
          id TEXT PRIMARY KEY,
          assessment_id TEXT NOT NULL,
          finding_id TEXT NOT NULL,
          lifecycle_state TEXT NOT NULL,
          last_decision TEXT,
          last_verification_id TEXT,
          updated_at TEXT NOT NULL,
          meta TEXT NOT NULL DEFAULT '{}',
          FOREIGN KEY (assessment_id) REFERENCES assessments_v2(id)
        );

        CREATE INDEX IF NOT EXISTS idx_verification_runs_assessment
          ON verification_runs(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_finding_ver_state_assessment
          ON finding_verification_state(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_finding_ver_state_finding
          ON finding_verification_state(finding_id);
        """
    )


_MIGRATIONS: dict[int, callable] = {
    1: _migration_1,
    2: _migration_2,
    3: _migration_3,
    4: _migration_4,
}


def migrate(conn: sqlite3.Connection) -> int:
    """Apply pending migrations. Enables foreign keys. Returns current schema version."""
    conn.execute("PRAGMA foreign_keys=ON")
    _ensure_migrations_table(conn)
    applied = _applied_versions(conn)
    latest = 0
    for version in sorted(_MIGRATIONS):
        latest = version
        if version in applied:
            continue
        _MIGRATIONS[version](conn)
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (version, _now()),
        )
    conn.commit()
    if applied:
        latest = max(latest, max(applied))
    return latest if (applied or _MIGRATIONS) else 0


def current_schema_version(conn: sqlite3.Connection) -> int:
    _ensure_migrations_table(conn)
    applied = _applied_versions(conn)
    return max(applied) if applied else 0
