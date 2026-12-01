"""Phase 1 — SQLite migrations and persistence."""

import sqlite3
import tempfile
from pathlib import Path

from security_coach.core.evidence import EvidenceRecord
from security_coach.core.findings import CanonicalFinding
from security_coach.core.lifecycle import AssessmentPhase, AssessmentRecord
from security_coach.storage.migrations import current_schema_version, migrate
from security_coach.storage.repository import Persistence


def test_migrate_creates_tables_and_fk():
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "t.db"
        conn = sqlite3.connect(str(db))
        conn.row_factory = sqlite3.Row
        ver = migrate(conn)
        assert ver >= 1
        assert current_schema_version(conn) == ver
        # Phase 5→2, Phase 6→3, Phase 7→4 (verification_runs)
        assert ver >= 4
        tables = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        for name in (
            "projects",
            "assessments_v2",
            "findings_v2",
            "evidence",
            "remediation_rows",
            "verification_events",
            "assessment_history",
            "audit_events",
            "schema_migrations",
            "control_results",
            "manual_workflow_events",
            "risk_snapshots",
            "risk_finding_scores",
            "risk_correlations",
            "risk_duplicate_groups",
            "risk_attack_paths",
            "risk_remediation_priorities",
            "verification_runs",
            "finding_verification_state",
        ):
            assert name in tables
        fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        assert fk == 1
        # Idempotent re-run
        assert migrate(conn) == ver
        conn.close()


def test_persist_assessment_findings_evidence():
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "p.db"
        with Persistence(path=db_path) as db:
            db.create_project(name="demo", project_id="proj-1")
            record = AssessmentRecord.create(
                project_id="proj-1",
                mode="url",
                target_metadata={"url": "http://localhost:8088"},
            )
            record.transition(AssessmentPhase.VALIDATING)
            record.transition(AssessmentPhase.RUNNING)
            record.transition(AssessmentPhase.EVIDENCE_COLLECTION)
            record.transition(AssessmentPhase.EVALUATING)
            record.transition(AssessmentPhase.COMPLETED)

            finding = CanonicalFinding(
                finding_id="f1",
                rule_id="headers.csp",
                source_engine="dynamic",
                control_ids=["checklist.12"],
                severity="medium",
                confidence="DIRECT",
                title="CSP",
                description="missing",
                status="Fail",
            )
            ev = EvidenceRecord.create(
                assessment_id=record.id,
                association="f1",
                source="dynamic",
                evidence_type="http_header",
                content="content-security-policy: absent",
            )
            finding.evidence_ids.append(ev.evidence_id)

            db.save_assessment_record(record)
            db.save_findings(record.id, [finding])
            db.save_evidence_many([ev])

            loaded = db.get_assessment_record(record.id)
            assert loaded is not None
            assert loaded.phase == AssessmentPhase.COMPLETED
            findings = db.get_findings(record.id)
            assert len(findings) == 1
            assert findings[0].rule_id == "headers.csp"
            evidence = db.get_evidence(record.id)
            assert len(evidence) == 1
            assert "absent" in evidence[0].content_redacted


def test_fk_rejects_orphan_finding():
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "fk.db"
        with Persistence(path=db_path) as db:
            db.create_project(name="p", project_id="p1")
            finding = CanonicalFinding(
                finding_id="orphan",
                rule_id="x",
                source_engine="static",
                title="t",
            )
            try:
                db.save_finding("missing-assessment", finding)
                raised = False
            except sqlite3.IntegrityError:
                raised = True
            assert raised
