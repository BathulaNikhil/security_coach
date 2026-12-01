"""Phase 8 — schema migration upgrade paths and data preservation."""

from __future__ import annotations

import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from security_coach.storage.migrations import (
    SCHEMA_VERSION,
    _ensure_migrations_table,
    _migration_1,
    _migration_2,
    _migration_3,
    _now,
    current_schema_version,
    migrate,
)


def _stamp_schema(conn: sqlite3.Connection, version: int) -> None:
    _ensure_migrations_table(conn)
    conn.execute(
        "INSERT OR REPLACE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
        (version, _now()),
    )
    conn.commit()


def _insert_dummy_assessment_finding(conn: sqlite3.Connection) -> None:
    ts = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO projects (id, name, created_at, meta) VALUES (?, ?, ?, ?)",
        ("p-dummy", "Dummy", ts, "{}"),
    )
    conn.execute(
        """
        INSERT INTO assessments_v2 (
          id, project_id, mode, catalog_version, engine_version,
          started_at, phase
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        ("a-dummy", "p-dummy", "url", "c1", "e1", ts, "completed"),
    )
    conn.execute(
        """
        INSERT INTO findings_v2 (
          finding_id, assessment_id, rule_id, source_engine,
          severity, confidence, title
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        ("f-dummy", "a-dummy", "demo.rule", "static", "low", "DIRECT", "Dummy finding"),
    )
    conn.commit()


def test_fresh_migrate_reaches_schema_version_10():
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "fresh.db"
        conn = sqlite3.connect(str(db))
        try:
            ver = migrate(conn)
            assert ver == SCHEMA_VERSION == 10
            assert current_schema_version(conn) == 10
            tables = {
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            assert "scenario_runs" in tables
            assert "browser_assessments" in tables
            assert "scenario_replays" in tables
            assert "remediation_records" in tables
            assert "patch_proposals" in tables
            assert "remediation_workspaces" in tables
            assert "patch_applications" in tables
        finally:
            conn.close()


def test_migrate_is_idempotent():
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "idem.db"
        conn = sqlite3.connect(str(db))
        first = migrate(conn)
        second = migrate(conn)
        third = migrate(conn)
        assert first == second == third == SCHEMA_VERSION
        versions = {
            int(r[0])
            for r in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        assert versions == {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
        conn.close()


def test_upgrade_from_v1_v2_v3_shapes():
    """Apply early migration bodies, stamp schema, then migrate() fills the gap."""

    def _scenario(apply_through: int, stamp_version: int) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / f"v{stamp_version}.db"
            conn = sqlite3.connect(str(db))
            conn.execute("PRAGMA foreign_keys=ON")
            if apply_through >= 1:
                _migration_1(conn)
            if apply_through >= 2:
                _migration_2(conn)
            if apply_through >= 3:
                _migration_3(conn)
            _stamp_schema(conn, stamp_version)
            assert current_schema_version(conn) == stamp_version

            ver = migrate(conn)
            assert ver == SCHEMA_VERSION
            tables = {
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            assert "verification_runs" in tables
            assert "finding_verification_state" in tables
            conn.close()

    _scenario(apply_through=1, stamp_version=1)
    _scenario(apply_through=2, stamp_version=2)
    _scenario(apply_through=3, stamp_version=3)


def test_migrate_preserves_assessment_and_finding_rows():
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "data.db"
        conn = sqlite3.connect(str(db))
        conn.execute("PRAGMA foreign_keys=ON")
        _migration_1(conn)
        _migration_2(conn)
        _stamp_schema(conn, 2)
        _insert_dummy_assessment_finding(conn)

        before = conn.execute("SELECT COUNT(*) FROM findings_v2").fetchone()[0]
        assert before == 1

        ver = migrate(conn)
        assert ver == SCHEMA_VERSION

        after = conn.execute(
            "SELECT finding_id, title FROM findings_v2 WHERE finding_id = ?",
            ("f-dummy",),
        ).fetchone()
        assert after is not None
        assert after[0] == "f-dummy"
        assert after[1] == "Dummy finding"

        assess = conn.execute(
            "SELECT id FROM assessments_v2 WHERE id = ?", ("a-dummy",)
        ).fetchone()
        assert assess is not None

        # Idempotent re-run must not drop v2 data
        migrate(conn)
        count = conn.execute("SELECT COUNT(*) FROM findings_v2").fetchone()[0]
        assert count == 1
        conn.close()