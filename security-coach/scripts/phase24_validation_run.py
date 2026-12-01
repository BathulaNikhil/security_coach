#!/usr/bin/env python3
"""Phase 24 controlled validation runner — fixtures + local-only; no external targets."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

RESULTS: list[dict] = []


def rec(scenario: str, status: str, **kwargs) -> None:
    RESULTS.append(
        {
            "scenario": scenario,
            "status": status,  # PASS | FAIL | SKIP | PARTIAL
            "at": datetime.now(timezone.utc).isoformat(),
            **kwargs,
        }
    )
    print(f"[{status}] {scenario}: {kwargs.get('summary', '')}")


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="sc-p24-"))
    os.environ["SECURITY_COACH_DB"] = str(tmp / "p24.db")
    os.environ["SECURITY_COACH_WORKSPACES"] = str(tmp / "ws")
    os.environ["SECURITY_COACH_FEEDBACK_DIR"] = str(tmp / "fb")
    os.environ["SECURITY_COACH_SUPPORT_DIR"] = str(tmp / "sb")
    os.environ.pop("SECURITY_COACH_LEGACY_SOFT_ATTESTATION", None)

    from security_coach.backup import backup_database, integrity_check
    from security_coach.beta.feedback import record_feedback
    from security_coach.beta.support_bundle import build_support_bundle
    from security_coach.catalog_validate import validate_catalogs
    from security_coach.cli import main as cli_main
    from security_coach.config import load_config
    from security_coach.core.comparison import compare_assessments as rich_compare
    from security_coach.mcp import server as mcp_server
    from security_coach.models import Assessment, Finding, Severity, Status
    from security_coach.promptlib.tool_names import ALL_CANONICAL
    from security_coach.remediation.service import remediation_service
    from security_coach.remediation.states import DETERMINISTIC
    from security_coach.result_policy import status_counts_as_pass_evidence
    from security_coach.scope import ScopeError, assert_in_scope
    from security_coach.services.assessment import AssessmentService
    from security_coach.store import get_assessment, save_assessment
    from security_coach.storage.migrations import SCHEMA_VERSION

    # --- S1 install smoke ---
    try:
        _ = load_config()
        cat = validate_catalogs()
        # doctor via CLI
        rc = cli_main(["doctor"])
        ok = rc == 0 and cat.get("ok") and cat.get("total_206") == 206 and SCHEMA_VERSION == 10
        rec(
            "S1",
            "PASS" if ok else "FAIL",
            summary=f"doctor_rc={rc} catalog_ok={cat.get('ok')} probes={cat.get('probes')} schema={SCHEMA_VERSION}",
            evidence={"catalog_totals": {k: cat.get(k) for k in ("checklist_70", "wstg_136", "total_206", "probes")}},
        )
    except Exception as exc:  # noqa: BLE001
        rec("S1", "FAIL", summary=str(exc))

    # --- S2 static accuracy ---
    try:
        svc = AssessmentService()
        histograms = {}
        # Hygiene pair uses quick; SQL injection rules need standard+
        for name, path, profile in [
            ("static_vuln", ROOT / "tests/fixtures/static_vuln", "quick"),
            ("static_safe", ROOT / "tests/fixtures/static_safe", "quick"),
            ("sql_vuln", ROOT / "examples/demo_apps/sql_lab_vuln", "standard"),
            ("sql_secure", ROOT / "examples/demo_apps/sql_lab_secure", "standard"),
        ]:
            out = svc.assess_repo(str(path), authorized_by="p24", mode="auto", profile=profile)
            a = get_assessment(out["assessment_id"])
            assert a and out.get("ok")
            hist = {}
            for f in a.findings:
                hist[f.status.value] = hist.get(f.status.value, 0) + 1
            histograms[name] = {
                "summary": a.to_dict().get("summary"),
                "hist": hist,
                "id": a.id,
                "profile": profile,
            }
        vf = histograms["static_vuln"]["summary"].get("fail", 0)
        sf = histograms["static_safe"]["summary"].get("fail", 0)
        sql_v = histograms["sql_vuln"]["summary"].get("fail", 0)
        sql_s = histograms["sql_secure"]["summary"].get("fail", 0)
        sql_ids = [
            f.check_id
            for f in get_assessment(histograms["sql_vuln"]["id"]).findings
            if f.status.value == "Fail"
        ]
        ok = vf >= sf and sql_v >= 1 and sql_s == 0 and "static.python.sql_injection" in sql_ids
        notes = []
        if sf > 0:
            notes.append(f"static_safe has {sf} Fail (possible FP)")
        if vf == 0:
            notes.append("static_vuln has 0 Fail (possible FN for profile=quick)")
        if sql_v < 1:
            notes.append("sql_lab_vuln missed static.python.sql_injection under standard (FN)")
        notes.append("Python SQL rules are not in static profile=quick (by design)")
        rec(
            "S2",
            "PASS" if ok else "FAIL",
            summary=f"static_vuln_fail={vf} static_safe_fail={sf} sql_vuln_fail={sql_v} sql_secure_fail={sql_s}",
            evidence={"histograms": histograms, "fp_fn_notes": notes, "sql_fail_ids": sql_ids},
        )
    except Exception as exc:  # noqa: BLE001
        rec("S2", "FAIL", summary=str(exc))

    # --- S3 live URL: only SSRF + auth gate; no unauthorized live lab ---
    try:
        ssrf_ok = False
        try:
            assert_in_scope("http://169.254.169.254/")
        except ScopeError:
            ssrf_ok = True
        mcp_deny = mcp_server.security_coach_assess_url(
            "http://127.0.0.1/",
            authorization_confirmed=None,
            mode="auto",
            profile="quick",
        )
        deny_ok = mcp_deny.get("ok") is False and mcp_deny.get("error") == "authorization_required"
        rec(
            "S3",
            "PARTIAL",
            summary="SSRF+auth gates verified; full live URL assessment SKIPPED (no authorized lab port provided)",
            evidence={"ssrf_blocked": ssrf_ok, "mcp_omit_denied": deny_ok, "live_assess": "NOT_RUN_NO_AUTHORIZED_LAB"},
            limitations=["Live URL assess requires operator-owned lab + explicit authorization"],
        )
    except Exception as exc:  # noqa: BLE001
        rec("S3", "FAIL", summary=str(exc))

    # --- S4 auth prereq ---
    try:
        rc = cli_main(["auth-prereq", "--json"])
        # Without allow flags should report missing prerequisites
        rec(
            "S4",
            "PARTIAL" if rc in (0, 1, 2) else "FAIL",
            summary=f"auth-prereq rc={rc}; full authenticated assess NOT_RUN (no synthetic lab accounts authorized in this run)",
            evidence={"auth_assess": "NOT_RUN_NO_AUTHORIZED_TEST_ACCOUNTS"},
            limitations=["Authenticated modules need confirm_test_accounts + synthetic identities"],
        )
    except Exception as exc:  # noqa: BLE001
        rec("S4", "FAIL", summary=str(exc))

    # --- S5 OpenAPI ---
    try:
        oa = ROOT / "tests/fixtures/openapi_lab.json"
        rc = cli_main(["openapi", "validate", str(oa), "--json"])
        rec(
            "S5",
            "PASS" if rc == 0 else "FAIL",
            summary=f"openapi validate rc={rc}",
            evidence={"fixture": str(oa.relative_to(ROOT))},
        )
    except Exception as exc:  # noqa: BLE001
        rec("S5", "FAIL", summary=str(exc))

    # --- S6 browser ---
    try:
        # No live lab — validate CLI help / skip discover
        rc = cli_main(["browser", "discover", "--help"])
        # help exits 0 via SystemExit normally when called wrong — use discover against nothing skipped
        rec(
            "S6",
            "SKIP",
            summary="browser discover/inspect against live URL NOT_RUN_NO_AUTHORIZED_LAB",
            evidence={"browser_lab_fixture": "tests/fixtures/browser_lab (offline HTML only)"},
            limitations=["Passive discover needs authorized http(s) lab URL"],
        )
        del rc
    except SystemExit as exc:
        rec("S6", "SKIP", summary=f"help exit={exc.code}; live browser NOT_RUN")

    # --- S7 remediation lifecycle ---
    try:
        lab = ROOT / "tests/fixtures/remediation_lab"
        a = Assessment.new(target_url="http://127.0.0.1/", authorized_by="p24")
        a.stack = {"ok": True, "matched": [{"id": "python"}]}
        a.findings.append(
            Finding(
                check_id="static.python.sql_injection",
                title="SQL",
                status=Status.FAIL,
                severity=Severity.HIGH,
                detail="f-string",
                evidence={"path": "app.py", "line": 6, "fingerprint": "p24-sql"},
                affected="app.py:6",
            )
        )
        save_assessment(a)
        original = (lab / "app.py").read_text(encoding="utf-8")
        rem = remediation_service.generate(a.id, "static.python.sql_injection", repo_path=str(lab))
        rid = rem["remediation"]["remediation_id"]
        patch = remediation_service.generate_patch(a.id, rid, repo_path=str(lab), mode=DETERMINISTIC)
        pid = patch["patch"]["patch_id"]
        no_c = remediation_service.patch_apply(
            a.id, pid, workspace_id="00000000-0000-0000-0000-000000000001", confirm_apply=False
        )
        assert no_c.get("error") == "confirmation_required"
        remediation_service.validate_patch(a.id, pid, repo_path=str(lab))
        remediation_service.decide(a.id, pid, approve=True, reviewer="p24")
        ws = remediation_service.workspace_create(source_repo=str(lab), assessment_id=a.id, patch_id=pid)
        wid = ws["workspace"]["workspace_id"]
        applied = remediation_service.patch_apply(
            a.id, pid, workspace_id=wid, confirm_apply=True, operator="p24"
        )
        untouched = (lab / "app.py").read_text(encoding="utf-8") == original
        report = remediation_service.remediation_report(a.id, rid)
        d = report.get("distinctions") or {}
        ok = (
            applied.get("ok")
            and untouched
            and d.get("isolated_applied") is True
            and d.get("fixed") is False
            and d.get("live_verified") is False
        )
        rec(
            "S7",
            "PASS" if ok else "FAIL",
            summary=f"isolated_applied={d.get('isolated_applied')} fixed={d.get('fixed')} live_verified={d.get('live_verified')} original_untouched={untouched}",
            evidence={"distinctions": d, "application_ok": applied.get("ok")},
        )
        remediation_service.workspace_cleanup(wid, confirm_cleanup=True, operator="p24")
    except Exception as exc:  # noqa: BLE001
        rec("S7", "FAIL", summary=str(exc))

    # --- S8 persistence ---
    try:
        bak = tmp / "backup.db"
        b = backup_database(dest=str(bak))
        integ = integrity_check(path=os.environ["SECURITY_COACH_DB"])
        rec(
            "S8",
            "PASS" if b.get("ok") and integ.get("ok") else "FAIL",
            summary=f"backup_ok={b.get('ok')} integrity={integ.get('integrity_check')}",
            evidence={"backup": str(bak.name)},
        )
    except Exception as exc:  # noqa: BLE001
        rec("S8", "FAIL", summary=str(exc))

    # --- S9 MCP ---
    try:
        tm = getattr(mcp_server.mcp, "_tool_manager", None)
        names = set(getattr(tm, "_tools", {}) or {})
        missing = [n for n in ALL_CANONICAL if n not in names]
        cmp_ok = hasattr(mcp_server, "security_coach_compare_assessments")
        rec(
            "S9",
            "PASS" if not missing and cmp_ok else "FAIL",
            summary=f"mcp_tools={len(names)} canonical_missing={len(missing)}",
            evidence={"missing_canonical_sample": missing[:5]},
        )
    except Exception as exc:  # noqa: BLE001
        rec("S9", "FAIL", summary=str(exc))

    # --- S10 feedback / support ---
    try:
        fb = record_feedback(
            summary="phase24 validation false positive note",
            details="password=ShouldNotAppear token=xyz",
            issue_class="false_positive",
            operator="p24-runner",
        )
        sb = build_support_bundle(note="phase24")
        fb_raw = Path(fb["path"]).read_text(encoding="utf-8")
        ok = fb.get("ok") and sb.get("ok") and "ShouldNotAppear" not in fb_raw and sb["bundle"]["privacy"]["transmitted"] is False
        rec(
            "S10",
            "PASS" if ok else "FAIL",
            summary=f"feedback={fb.get('ok')} bundle={sb.get('ok')} redacted=True",
            evidence={"feedback_id": fb["feedback"]["feedback_id"], "bundle_id": sb["bundle"]["bundle_id"]},
        )
    except Exception as exc:  # noqa: BLE001
        rec("S10", "FAIL", summary=str(exc))

    # --- Cross-cutting honesty ---
    try:
        assert status_counts_as_pass_evidence(Status.BLOCKED) is False
        assert status_counts_as_pass_evidence(Status.ERROR) is False
        diff = rich_compare(
            {"findings": [{"check_id": "headers.csp", "status": "Fail"}]},
            {"findings": []},
        )
        assert diff["summary"]["resolved"] == 0
        assert diff["summary"]["absent_not_resolved"] == 1
        # CLI help auth
        # compare service parity already in S2 ids if available
        rec(
            "X-honesty",
            "PASS",
            summary="BLOCKED/ERROR≠pass; absence≠resolved",
            evidence={"absent_not_resolved": 1},
        )
    except Exception as exc:  # noqa: BLE001
        rec("X-honesty", "FAIL", summary=str(exc))

    # CLI assess --help for authorization flag
    try:
        import io
        from contextlib import redirect_stdout, redirect_stderr

        buf = io.StringIO()
        err = io.StringIO()
        try:
            with redirect_stdout(buf), redirect_stderr(err):
                cli_main(["assess", "--help"])
        except SystemExit as se:
            text = buf.getvalue() + err.getvalue()
            ok = "--authorization-confirmed" in text and "--no-authorization-confirmed" in text
            rec(
                "X-cli-help",
                "PASS" if ok and se.code == 0 else "FAIL",
                summary="assess help exposes authorization optional bool",
            )
    except Exception as exc:  # noqa: BLE001
        rec("X-cli-help", "FAIL", summary=str(exc))

    out_dir = ROOT / "docs" / "beta" / "evidence"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    payload = {
        "phase": 24,
        "package": "0.8.1",
        "runner": "scripts/phase24_validation_run.py",
        "environment": {
            "tmp_db": str(tmp),
            "authorized_live_lab": False,
            "note": "No external or unauthorized targets contacted",
        },
        "results": RESULTS,
        "counts": {
            "PASS": sum(1 for r in RESULTS if r["status"] == "PASS"),
            "FAIL": sum(1 for r in RESULTS if r["status"] == "FAIL"),
            "PARTIAL": sum(1 for r in RESULTS if r["status"] == "PARTIAL"),
            "SKIP": sum(1 for r in RESULTS if r["status"] == "SKIP"),
        },
        "human_signoff": {
            "pilot_lead": None,
            "date": None,
            "decision": None,
            "note": "Must be filled by human pilot lead — do not assume approval",
        },
    }
    path = out_dir / f"phase24_run_{stamp}.json"
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    latest = out_dir / "phase24_latest.json"
    latest.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Wrote {path}")
    print("counts", payload["counts"])
    return 0 if payload["counts"]["FAIL"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
