"""Phase 20 — isolated workspace, patch apply integrity, verification honesty."""

from __future__ import annotations

from pathlib import Path

from security_coach.mcp import server as mcp_server
from security_coach.models import Assessment, Finding, Severity, Status
from security_coach.remediation.apply import _apply_unified_diff_to_text, content_fingerprint
from security_coach.remediation.patch.generate import _try_parameterize_python_sql
from security_coach.remediation.service import remediation_service
from security_coach.remediation.states import DETERMINISTIC
from security_coach.store import save_assessment

LAB = Path(__file__).resolve().parents[1] / "fixtures" / "remediation_lab"


def _sql_assessment() -> Assessment:
    a = Assessment.new(target_url="http://127.0.0.1/", authorized_by="qa-p20")
    a.stack = {"ok": True, "matched": [{"id": "python"}]}
    a.findings.append(
        Finding(
            check_id="static.python.sql_injection",
            title="SQL f-string",
            status=Status.FAIL,
            severity=Severity.HIGH,
            detail="Potential SQL concatenation",
            evidence={
                "path": "app.py",
                "line": 6,
                "snippet_redacted": "SELECT * FROM users WHERE id",
                "fingerprint": "sql-p20",
            },
            affected="app.py:6",
        )
    )
    save_assessment(a)
    return a


def test_parameterize_sql_helper():
    line = "    query = f\"SELECT * FROM users WHERE id = '{user_id}'\""
    out = _try_parameterize_python_sql(line)
    assert out is not None
    assert "?" in out
    assert "user_id" in out
    assert "f\"" not in out


def test_apply_unified_diff_preserves_lf_and_rejects_mismatch():
    text = "a\nb\nc\n"
    diff = "--- a/x\n+++ b/x\n@@ -2,1 +2,1 @@\n-b\n+B\n"
    ok = _apply_unified_diff_to_text(text, diff, rel="x")
    assert ok["ok"] is True
    assert ok["text"] == "a\nB\nc\n"
    bad = _apply_unified_diff_to_text("a\nZ\nc\n", diff, rel="x")
    assert bad["ok"] is False
    assert bad["error"] == "context_mismatch"


def test_workspace_create_leaves_original_unchanged(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_WORKSPACES", str(tmp_path / "ws"))
    original = (LAB / "app.py").read_text(encoding="utf-8")
    created = remediation_service.workspace_create(source_repo=str(LAB), operator="qa")
    assert created["ok"]
    ws = created["workspace"]
    assert ws["status"] == "READY"
    assert ws["isolation_claims"]["os_sandbox"] is False
    assert (LAB / "app.py").read_text(encoding="utf-8") == original
    # Mutate workspace only
    wpath = Path(ws["workspace_path"])
    (wpath / "app.py").write_text(original + "\n# workspace only\n", encoding="utf-8")
    assert (LAB / "app.py").read_text(encoding="utf-8") == original
    cleaned = remediation_service.workspace_cleanup(
        ws["workspace_id"], confirm_cleanup=True, operator="qa"
    )
    assert cleaned["ok"]
    assert cleaned["original_repo_untouched"] is True


def test_apply_requires_confirm_and_approval(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_WORKSPACES", str(tmp_path / "ws"))
    a = _sql_assessment()
    rem = remediation_service.generate(a.id, "static.python.sql_injection", repo_path=str(LAB))
    patch = remediation_service.generate_patch(
        a.id, rem["remediation"]["remediation_id"], repo_path=str(LAB), mode=DETERMINISTIC
    )
    assert patch["ok"]
    pid = patch["patch"]["patch_id"]
    ws = remediation_service.workspace_create(
        source_repo=str(LAB), assessment_id=a.id, patch_id=pid
    )
    wid = ws["workspace"]["workspace_id"]

    no_confirm = remediation_service.patch_apply(
        a.id, pid, workspace_id=wid, confirm_apply=False, operator="qa"
    )
    assert no_confirm["ok"] is False
    assert no_confirm["error"] == "confirmation_required"

    no_approval = remediation_service.patch_apply(
        a.id, pid, workspace_id=wid, confirm_apply=True, operator="qa"
    )
    assert no_approval["ok"] is False
    assert no_approval["error"] == "approval_required"


def test_apply_approved_patch_in_isolation(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_WORKSPACES", str(tmp_path / "ws"))
    original = (LAB / "app.py").read_text(encoding="utf-8")
    a = _sql_assessment()
    rem = remediation_service.generate(a.id, "static.python.sql_injection", repo_path=str(LAB))
    patch = remediation_service.generate_patch(
        a.id, rem["remediation"]["remediation_id"], repo_path=str(LAB), mode=DETERMINISTIC
    )
    assert patch["ok"]
    pid = patch["patch"]["patch_id"]
    assert patch["patch"].get("content_fingerprint") == content_fingerprint(
        patch["patch"]["unified_diff"]
    )
    remediation_service.validate_patch(a.id, pid, repo_path=str(LAB))
    remediation_service.decide(a.id, pid, approve=True, reviewer="qa", notes="ok")

    ws = remediation_service.workspace_create(
        source_repo=str(LAB), assessment_id=a.id, patch_id=pid
    )
    wid = ws["workspace"]["workspace_id"]
    applied = remediation_service.patch_apply(
        a.id, pid, workspace_id=wid, confirm_apply=True, operator="qa"
    )
    assert applied["ok"]
    assert applied["status"] == "APPLIED"
    assert applied["original_repo_untouched"] is True
    assert applied["verification_status"] == "APPLIED_IN_ISOLATION_NOT_LIVE_VERIFIED"
    assert (LAB / "app.py").read_text(encoding="utf-8") == original
    wfile = Path(applied["workspace"]["workspace_path"]) / "app.py"
    assert wfile.read_text(encoding="utf-8") != original
    assert "?" in wfile.read_text(encoding="utf-8") or "SECURITY" in wfile.read_text(encoding="utf-8")

    # Tamper fingerprint rejection on a fresh workspace
    from security_coach.store import get_assessment

    loaded = get_assessment(a.id)
    assert loaded
    for p in loaded.meta.get("patch_proposals") or []:
        if p.get("patch_id") == pid:
            p["content_fingerprint"] = "deadbeef"
    save_assessment(loaded)
    ws2 = remediation_service.workspace_create(source_repo=str(LAB), assessment_id=a.id)
    bad = remediation_service.patch_apply(
        a.id, pid, workspace_id=ws2["workspace"]["workspace_id"], confirm_apply=True, operator="qa"
    )
    assert bad["ok"] is False
    assert bad["error"] in {"patch_tampered_or_stale", "patch_fingerprint_mismatch"}

    report = remediation_service.remediation_report(a.id, rem["remediation"]["remediation_id"])
    assert report["ok"]
    assert report["distinctions"]["live_verified"] is False
    assert report["distinctions"]["fix_verified"] is False
    assert report["distinctions"]["deployed"] is False

    verify = remediation_service.remediation_verify(
        a.id,
        rem["remediation"]["remediation_id"],
        authorization_confirmed=False,
        run_replay=True,
    )
    assert verify["ok"]
    assert verify["report"]["verified_fixed"] is False
    assert verify["report"]["deployed"] is False

    remediation_service.workspace_cleanup(wid, confirm_cleanup=True)
    remediation_service.workspace_cleanup(ws2["workspace"]["workspace_id"], confirm_cleanup=True)


def test_cleanup_requires_confirmation(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_WORKSPACES", str(tmp_path / "ws"))
    ws = remediation_service.workspace_create(source_repo=str(LAB))
    r = remediation_service.workspace_cleanup(ws["workspace"]["workspace_id"], confirm_cleanup=False)
    assert r["ok"] is False
    assert r["error"] == "confirmation_required"
    remediation_service.workspace_cleanup(
        ws["workspace"]["workspace_id"], confirm_cleanup=True
    )


def test_mcp_phase20_tools():
    assert len(mcp_server.list_phase20_tool_names()) == 8
    assert "security_coach_patch_apply" in mcp_server.list_phase20_tool_names()


def test_preview_does_not_apply(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_WORKSPACES", str(tmp_path / "ws"))
    a = _sql_assessment()
    rem = remediation_service.generate(a.id, "static.python.sql_injection", repo_path=str(LAB))
    patch = remediation_service.generate_patch(
        a.id, rem["remediation"]["remediation_id"], repo_path=str(LAB), mode=DETERMINISTIC
    )
    prev = remediation_service.patch_preview(a.id, patch["patch"]["patch_id"])
    assert prev["ok"]
    assert prev["requires_confirm_apply"] is True
    assert prev["applies_to_worktree"] is False
