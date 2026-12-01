"""CLI: assess | verify | report | matrix | manual | compare — shared engine, no web UI."""

from __future__ import annotations

import argparse
import json
import os
import sys

from .catalog_matrix import build_implementation_matrix
from .manual_submit import compare_assessments, list_pending_manual, submit_manual_result
from .remediate import markdown_report
from .runner import run_assessment
from .scope import ScopeError
from .store import get_assessment, list_assessments, save_assessment


def _print_assessment(a, *, show_catalog: bool) -> None:
    layers = (a.meta or {}).get("layers") or {}
    summary = a.to_dict().get("summary") or {}
    secured = (a.meta or {}).get("secured") or {}
    print(
        f"assessment_id={a.id} risk={a.risk_score} mode={(a.meta or {}).get('mode', 'auto')} "
        f"auto={layers.get('mvp_probes', '?')} manual={layers.get('manual_guides', 0)} "
        f"checklist70={layers.get('checklist_70', '?')} wstg136={layers.get('wstg_136', '?')}"
    )
    if secured:
        print(
            f"## Badge: {secured.get('badge')} "
            f"(closed {secured.get('closed')}/{secured.get('total_206')}; "
            f"open {secured.get('open')})"
        )
    print(
        f"## Findings summary: pass={summary.get('pass')} fail={summary.get('fail')} "
        f"na={summary.get('na')} manual={summary.get('manual')} "
        f"blocked={summary.get('blocked')} error={summary.get('error')} "
        f"total={summary.get('total')}"
    )
    print("## Automated probes")
    for f in a.findings:
        if str(f.check_id).startswith("manual."):
            continue
        print(f"  [{f.status.value}] {f.check_id}: {f.detail}")
    manuals = [f for f in a.findings if str(f.check_id).startswith("manual.")]
    if manuals:
        print(f"## Manual guides ({len(manuals)} — submit results with `manual submit`)")
        for f in manuals[:12]:
            print(f"  [{f.status.value}] {f.check_id}: {f.title}")
        if len(manuals) > 12:
            print(f"  ... {len(manuals) - 12} more")
    if show_catalog:
        cov = (a.meta or {}).get("catalog_coverage") or {}
        c70 = (cov.get("checklist_70") or {}).get("summary") or {}
        w136 = (cov.get("wstg_136") or {}).get("summary") or {}
        print(
            f"## Checklist-70: pass={c70.get('pass')} fail={c70.get('fail')} "
            f"na={c70.get('na')} manual={c70.get('manual')} "
            f"automated={c70.get('automated')}/{c70.get('total')}"
        )
        print(
            f"## WSTG-136: pass={w136.get('pass')} fail={w136.get('fail')} "
            f"na={w136.get('na')} manual={w136.get('manual')} "
            f"automated={w136.get('automated')}/{w136.get('total')}"
        )
        mx = (a.meta or {}).get("coverage_matrix") or {}
        impl = mx.get("implementation_matrix_totals") or {}
        if impl:
            print(
                f"## Implementation: checklist auto={impl.get('checklist_with_automation')} "
                f"manual-only={impl.get('checklist_manual_only')} | "
                f"wstg auto={impl.get('wstg_with_automation')} "
                f"manual-only={impl.get('wstg_manual_only')}"
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="security-coach",
        description=(
            "Website Security Assessment Toolkit (CLI + MCP). "
            "Safe automated probes + guided manual workflows across checklist-70 + WSTG-136."
        ),
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_assess = sub.add_parser(
        "assess",
        help="Run 206-point assessment (no allowlist; SSRF/metadata still blocked)",
    )
    p_assess.add_argument("url")
    p_assess.add_argument(
        "--by",
        default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli",
        help="Operator name recorded on the report",
    )
    p_assess.add_argument("--repo", default=None, help="Local repo path for stack detection")
    p_assess.add_argument(
        "--allow-private",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Allow loopback/private IPs (default: on). Use --no-allow-private to deny.",
    )
    p_assess.add_argument(
        "--mode",
        choices=("auto", "full"),
        default="full",
        help="full=probes + Manual guides for 206 (default); auto=probes only",
    )
    p_assess.add_argument(
        "--profile",
        choices=("quick", "standard", "comprehensive"),
        default="comprehensive",
        help="Dynamic probe profile (Phase 2). Default comprehensive=all probes; not a pentest.",
    )
    p_assess.add_argument(
        "--allow-authenticated",
        action="store_true",
        help="Enable gated auth/session/authz modules (requires test credentials/roles)",
    )
    p_assess.add_argument(
        "--allow-api-probes",
        action="store_true",
        help="Enable api.* probes (OPTIONS/POST). Also enabled when --api-base is set.",
    )
    p_assess.add_argument("--allow-lockout-probe", action="store_true")
    p_assess.add_argument("--auth-user", default=None)
    p_assess.add_argument("--auth-pass", default=None)
    p_assess.add_argument("--auth-token", default=None)
    p_assess.add_argument("--auth-json", default=None, help="Local JSON with username/password/token")
    p_assess.add_argument("--login-url", default=None)
    p_assess.add_argument("--logout-url", default=None)
    p_assess.add_argument("--authz-protected-url", default=None)
    p_assess.add_argument("--authz-admin-url", default=None)
    p_assess.add_argument("--authz-object-url-template", default=None)
    p_assess.add_argument("--object-id-a", default=None)
    p_assess.add_argument("--object-id-b", default=None)
    p_assess.add_argument("--role-a-json", default=None)
    p_assess.add_argument("--role-b-json", default=None)
    p_assess.add_argument("--roles-json", default=None)
    p_assess.add_argument("--api-base", default=None)
    p_assess.add_argument("--api-protected-path", default=None)
    p_assess.add_argument("--api-post-path", default=None)
    p_assess.add_argument("--json", action="store_true")
    p_assess.add_argument(
        "--catalog",
        action="store_true",
        help="Print checklist-70 / WSTG-136 summary (always included in --json)",
    )

    p_verify = sub.add_parser(
        "verify",
        help="Phase 7 verification — re-check remediations via existing engines",
    )
    vsub = p_verify.add_subparsers(dest="verify_cmd")
    p_verify.add_argument(
        "assessment_id_positional",
        nargs="?",
        default=None,
        help="Bare form: security-coach verify <assessment-id>",
    )
    p_verify.add_argument(
        "--by",
        default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli",
    )
    p_verify.add_argument(
        "--allow-private",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Allow loopback/private IPs when re-probing (default: on)",
    )
    p_verify.add_argument("--authorization-confirmed", action="store_true", default=True)
    p_verify.add_argument("--json", action="store_true")
    p_vf = vsub.add_parser("finding", help="Verify one finding")
    p_vf.add_argument("finding_id")
    p_vf.add_argument("--assessment", required=True)
    p_vf.add_argument("--by", default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli")
    p_vf.add_argument("--json", action="store_true")
    p_vp = vsub.add_parser("plan", help="Show verification plan for a finding")
    p_vp.add_argument("finding_id")
    p_vp.add_argument("--assessment", required=True)
    p_vp.add_argument("--json", action="store_true")
    p_vs = vsub.add_parser("status", help="Verification run status")
    p_vs.add_argument("verification_id")
    p_vs.add_argument("--assessment", default=None)
    p_vs.add_argument("--json", action="store_true")
    p_vh = vsub.add_parser("history", help="Verification history for a finding")
    p_vh.add_argument("finding_id")
    p_vh.add_argument("--assessment", required=True)
    p_vh.add_argument("--json", action="store_true")
    p_vr = vsub.add_parser("regressions", help="Regression report for an assessment")
    p_vr.add_argument("assessment_id")
    p_vr.add_argument("--against", default=None)
    p_vr.add_argument("--json", action="store_true")
    p_vrep = vsub.add_parser("report", help="Structured verification report")
    p_vrep.add_argument("verification_id")
    p_vrep.add_argument("--assessment", default=None)
    p_vrep.add_argument("--json", action="store_true")
    p_vm = vsub.add_parser("manual", help="Manual verification accept/reject")
    p_vm.add_argument("finding_id")
    p_vm.add_argument("--assessment", required=True)
    p_vm.add_argument("--accept", action="store_true", default=True)
    p_vm.add_argument("--reject", action="store_true")
    p_vm.add_argument("--evidence", default="")
    p_vm.add_argument("--reason", default="")
    p_vm.add_argument("--by", default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli")
    p_vm.add_argument("--json", action="store_true")

    p_report = sub.add_parser("report", help="Print markdown report (includes catalog coverage)")
    p_report.add_argument("assessment_id")

    p_list = sub.add_parser("list", help="List recent assessments")

    p_c70 = sub.add_parser("checklist", help="Inspect the 70-point security checklist catalog")
    p_c70.add_argument("--week", type=int, default=None)
    p_c70.add_argument("--search", default=None, help="Case-insensitive title/id search")
    p_c70.add_argument("--json", action="store_true")

    p_wstg = sub.add_parser("wstg", help="Inspect the OWASP WSTG-136 catalog")
    p_wstg.add_argument("--category", default=None, help="e.g. CONF, INJT, SESS")
    p_wstg.add_argument("--search", default=None)
    p_wstg.add_argument("--json", action="store_true")

    p_matrix = sub.add_parser(
        "matrix",
        help="Print implementation coverage matrix (every checklist + WSTG entry)",
    )
    p_matrix.add_argument("--json", action="store_true")
    p_matrix.add_argument(
        "--write",
        default=None,
        help="Write COVERAGE.md (or path) with the matrix summary",
    )

    p_manual = sub.add_parser("manual", help="Guided manual testing helpers")
    man_sub = p_manual.add_subparsers(dest="manual_cmd", required=True)
    p_man_list = man_sub.add_parser("list", help="List manual workflow items for an assessment")
    p_man_list.add_argument("assessment_id")
    p_man_list.add_argument("--json", action="store_true")
    p_man_show = man_sub.add_parser("show", help="Show procedure for a catalog entry")
    p_man_show.add_argument("catalog_ref", help="checklist.<id> or wstg.<WSTG-ID>")
    p_man_pending = man_sub.add_parser("pending", help="List Manual findings awaiting submission")
    p_man_pending.add_argument("assessment_id")
    p_man_pending.add_argument("--json", action="store_true")
    p_man_sub = man_sub.add_parser("submit", help="Submit Pass/Fail/N/A/Blocked for a manual finding")
    p_man_sub.add_argument("assessment_id")
    p_man_sub.add_argument("check_id", help="e.g. manual.checklist.12 or manual.wstg.WSTG-ATHN-01")
    p_man_sub.add_argument("status", choices=("pass", "fail", "na", "blocked", "manual"))
    p_man_sub.add_argument("--evidence", default="")
    p_man_sub.add_argument("--notes", default="")
    p_man_sub.add_argument(
        "--by",
        default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli",
    )
    p_man_sub.add_argument("--json", action="store_true")

    p_cmp = sub.add_parser("compare", help="Compare two assessments by finding status")
    p_cmp.add_argument("assessment_a")
    p_cmp.add_argument("assessment_b")
    p_cmp.add_argument("--json", action="store_true")

    p_risk = sub.add_parser("risk", help="Phase 6 risk intelligence (scoring, correlation, paths)")
    risk_sub = p_risk.add_subparsers(dest="risk_cmd")
    p_risk_ov = risk_sub.add_parser("overview", help="Risk overview (default)")
    p_risk_ov.add_argument("assessment_id")
    p_risk_ov.add_argument("--rebuild", action="store_true")
    p_risk_ov.add_argument("--json", action="store_true")
    for name, help_txt in (
        ("findings", "Per-finding risk scores"),
        ("correlations", "Evidence-based correlations"),
        ("duplicates", "Duplicate candidate groups"),
        ("attack-paths", "Defensive attack-path relationships"),
        ("fix-priority", "Remediation priority queue"),
    ):
        p = risk_sub.add_parser(name, help=help_txt)
        p.add_argument("assessment_id")
        p.add_argument("--offset", type=int, default=0)
        p.add_argument("--limit", type=int, default=50)
        p.add_argument("--rebuild", action="store_true")
        p.add_argument("--json", action="store_true")
    p_risk_cmp = risk_sub.add_parser("compare", help="Compare risk snapshots")
    p_risk_cmp.add_argument("old_id")
    p_risk_cmp.add_argument("new_id")
    p_risk_cmp.add_argument("--json", action="store_true")
    p_risk_ex = risk_sub.add_parser("explain", help="Explain risk score for one finding")
    p_risk_ex.add_argument("assessment_id")
    p_risk_ex.add_argument("finding_id")
    p_risk_ex.add_argument("--json", action="store_true")
    # Bare: security-coach risk <assessment-id>
    p_risk.add_argument("assessment_id_positional", nargs="?", default=None)
    p_risk.add_argument("--rebuild", action="store_true", default=False)
    p_risk.add_argument("--json", action="store_true", default=False)

    # Production aliases / Mode A–C
    p_assess_url = sub.add_parser("assess-url", help="Mode A: dynamic URL assessment (alias of assess)")
    p_assess_url.add_argument("url")
    p_assess_url.add_argument("--by", default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli")
    p_assess_url.add_argument("--repo", default=None)
    p_assess_url.add_argument("--mode", choices=("auto", "full"), default="full")
    p_assess_url.add_argument(
        "--profile",
        choices=("quick", "standard", "comprehensive"),
        default="comprehensive",
        help="quick | standard | comprehensive (default: all probes; not a penetration test)",
    )
    p_assess_url.add_argument("--allow-private", action=argparse.BooleanOptionalAction, default=True)
    p_assess_url.add_argument(
        "--allow-api-probes",
        action="store_true",
        help="Enable api.* probes. Also enabled when --api-base is set.",
    )
    p_assess_url.add_argument("--api-base", default=None)
    p_assess_url.add_argument("--json", action="store_true")
    p_assess_url.add_argument("--catalog", action="store_true")

    p_assess_repo = sub.add_parser("assess-repo", help="Mode B: static repository assessment")
    p_assess_repo.add_argument("repo_path")
    p_assess_repo.add_argument("--by", default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli")
    p_assess_repo.add_argument("--mode", choices=("auto", "full"), default="full")
    p_assess_repo.add_argument(
        "--profile",
        choices=("quick", "standard", "comprehensive"),
        default="comprehensive",
        help="Static rule profile (not a full commercial SAST).",
    )
    p_assess_repo.add_argument("--json", action="store_true")

    p_proj = sub.add_parser("assess-project", help="Mode C: combine repo + URL assessments")
    p_proj.add_argument("--repo", default=None)
    p_proj.add_argument("--url", default=None)
    p_proj.add_argument("--by", default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli")
    p_proj.add_argument("--mode", choices=("auto", "full"), default="full")
    p_proj.add_argument("--allow-private", action=argparse.BooleanOptionalAction, default=True)
    p_proj.add_argument("--json", action="store_true")

    p_status = sub.add_parser("status", help="Show Secured badge / progress for an assessment")
    p_status.add_argument("assessment_id")
    p_status.add_argument("--json", action="store_true")

    p_fq = sub.add_parser("fix-queue", help="Prioritized open findings with how-to-fix")
    p_fq.add_argument("assessment_id")
    p_fq.add_argument("--limit", type=int, default=40)
    p_fq.add_argument("--json", action="store_true")

    p_explain = sub.add_parser("explain", help="Attack-path style explanation for a finding")
    p_explain.add_argument("assessment_id")
    p_explain.add_argument("check_id")
    p_explain.add_argument("--json", action="store_true")

    p_cov = sub.add_parser(
        "coverage",
        help="Phase 5 multi-axis coverage report (not a single misleading %% score)",
    )
    p_cov.add_argument("--json", action="store_true")
    p_cov.add_argument("--write", default=None, help="Also write legacy COVERAGE.md via matrix")
    p_cov.add_argument("--by-category", action="store_true")
    p_cov.add_argument("--by-stack", action="store_true")
    p_cov.add_argument("--by-engine", action="store_true")
    p_cov.add_argument("--assessment-id", default=None)

    p_cat = sub.add_parser("catalog", help="Catalog operations")
    cat_sub = p_cat.add_subparsers(dest="catalog_cmd", required=True)
    cat_sub.add_parser("validate", help="Validate 70+136 catalogs and check-map")
    p_cat_show = cat_sub.add_parser("show", help="Show control intelligence for one control")
    p_cat_show.add_argument("control_id", help="checklist.N or wstg.WSTG-…")

    p_cfg = sub.add_parser("config", help="Show resolved non-secret configuration")
    p_cfg.add_argument("--json", action="store_true")

    p_doctor = sub.add_parser("doctor", help="Diagnostics without exposing secrets")
    p_doctor.add_argument("--json", action="store_true")

    p_db = sub.add_parser("db", help="Database backup / restore / integrity")
    db_sub = p_db.add_subparsers(dest="db_cmd", required=True)
    p_db_bak = db_sub.add_parser("backup", help="Backup SQLite database")
    p_db_bak.add_argument("--dest", default=None)
    p_db_bak.add_argument("--json", action="store_true")
    p_db_res = db_sub.add_parser("restore", help="Restore SQLite database from backup")
    p_db_res.add_argument("backup_file")
    p_db_res.add_argument("--force", action="store_true")
    p_db_res.add_argument("--json", action="store_true")
    p_db_int = db_sub.add_parser("integrity", help="PRAGMA integrity_check")
    p_db_int.add_argument("--json", action="store_true")

    p_evidence = sub.add_parser("evidence", help="List evidence for an assessment")
    p_evidence.add_argument("assessment_id")
    p_evidence.add_argument("--json", action="store_true")

    p_export = sub.add_parser("export", help="Export assessment as json or markdown")
    p_export.add_argument("assessment_id")
    p_export.add_argument("--format", choices=("json", "markdown"), default="markdown")

    args = parser.parse_args(argv)

    # Normalize aliases
    if args.cmd == "assess-url":
        args.cmd = "assess"
        # assess-url subset flags — fill defaults expected by assess handler
        for name, default in (
            ("allow_authenticated", False),
            ("allow_api_probes", False),
            ("allow_lockout_probe", False),
            ("auth_user", None),
            ("auth_pass", None),
            ("auth_token", None),
            ("auth_json", None),
            ("login_url", None),
            ("logout_url", None),
            ("authz_protected_url", None),
            ("authz_admin_url", None),
            ("authz_object_url_template", None),
            ("object_id_a", None),
            ("object_id_b", None),
            ("role_a_json", None),
            ("role_b_json", None),
            ("roles_json", None),
            ("api_base", None),
            ("api_protected_path", None),
            ("api_post_path", None),
            ("profile", "comprehensive"),
        ):
            if not hasattr(args, name):
                setattr(args, name, default)

    if args.cmd == "checklist":
        from .catalog import checklist_items

        items = checklist_items()
        if args.week is not None:
            items = [i for i in items if i.get("week") == args.week]
        if args.search:
            q = args.search.lower()
            items = [
                i
                for i in items
                if q in str(i.get("id", "")).lower()
                or q in str(i.get("title", "")).lower()
                or q in str(i.get("name", "")).lower()
            ]
        if args.json:
            print(json.dumps({"count": len(items), "items": items}, indent=2))
        else:
            print(f"checklist-70 count={len(items)}")
            for i in items:
                print(
                    f"  #{i.get('id')} week={i.get('week')}  "
                    f"{i.get('title') or i.get('name') or ''}"
                )
        return 0

    if args.cmd == "wstg":
        from .catalog import wstg_cases

        cases = wstg_cases()
        if args.category:
            cat = args.category.strip().upper()
            cases = [
                c
                for c in cases
                if str(c.get("category", "")).upper() == cat
                or str(c.get("id", "")).upper().startswith(f"WSTG-{cat}")
            ]
        if args.search:
            q = args.search.lower()
            cases = [
                c
                for c in cases
                if q in str(c.get("id", "")).lower()
                or q in str(c.get("title", "")).lower()
                or q in str(c.get("name", "")).lower()
            ]
        if args.json:
            print(json.dumps({"count": len(cases), "cases": cases}, indent=2))
        else:
            print(f"wstg-136 count={len(cases)}")
            for c in cases:
                print(
                    f"  {c.get('id')}  [{c.get('category')}]  "
                    f"{c.get('title') or c.get('name') or ''}"
                )
        return 0

    if args.cmd == "matrix":
        matrix = build_implementation_matrix()
        if args.write:
            path = args.write if args.write.endswith(".md") else "COVERAGE.md"
            _write_coverage_md(path, matrix)
            print(f"wrote {path}")
        if args.json:
            # Trim procedure bodies for terminal size unless writing file
            slim = {
                "checklist_70": {
                    "total": matrix["checklist_70"]["total"],
                    "with_automation": matrix["checklist_70"]["with_automation"],
                    "manual_only": matrix["checklist_70"]["manual_only"],
                    "items": [
                        {
                            k: r[k]
                            for k in (
                                "catalog_id",
                                "title",
                                "week",
                                "automated_checks",
                                "has_automation",
                                "workflow",
                                "manual_procedure_id",
                            )
                        }
                        for r in matrix["checklist_70"]["items"]
                    ],
                },
                "wstg_136": {
                    "total": matrix["wstg_136"]["total"],
                    "with_automation": matrix["wstg_136"]["with_automation"],
                    "manual_only": matrix["wstg_136"]["manual_only"],
                    "items": [
                        {
                            k: r[k]
                            for k in (
                                "catalog_id",
                                "title",
                                "category",
                                "automated_checks",
                                "has_automation",
                                "workflow",
                                "manual_procedure_id",
                            )
                        }
                        for r in matrix["wstg_136"]["items"]
                    ],
                },
                "note": matrix["note"],
            }
            print(json.dumps(slim, indent=2))
        else:
            print(
                f"checklist-70: total={matrix['checklist_70']['total']} "
                f"auto={matrix['checklist_70']['with_automation']} "
                f"manual-only={matrix['checklist_70']['manual_only']}"
            )
            print(
                f"wstg-136: total={matrix['wstg_136']['total']} "
                f"auto={matrix['wstg_136']['with_automation']} "
                f"manual-only={matrix['wstg_136']['manual_only']}"
            )
            print(matrix["note"])
        return 0

    if args.cmd == "coverage":
        from .services.coverage_report import build_coverage_report

        by = None
        if getattr(args, "by_category", False):
            by = "category"
        elif getattr(args, "by_stack", False):
            by = "stack"
        elif getattr(args, "by_engine", False):
            by = "engine"
        report = build_coverage_report(
            assessment_id=getattr(args, "assessment_id", None),
            by=by,
        )
        if getattr(args, "write", None):
            matrix = build_implementation_matrix()
            _write_coverage_md(args.write if args.write != "COVERAGE.md" else "COVERAGE.md", matrix)
        if args.json or True:
            # Always structured — human summary header then JSON body when not --json
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                auto = report.get("automation_classification") or {}
                print(
                    f"controls={report.get('total_controls')} "
                    f"AUTOMATED={auto.get('AUTOMATED')} PARTIAL={auto.get('PARTIAL')} "
                    f"MANUAL={auto.get('MANUAL')} UNSUPPORTED={auto.get('UNSUPPORTED')}"
                )
                print(
                    "Axes A–I are separate metrics — not one coverage percentage. "
                    "Use --json for full report."
                )
                if by:
                    key = {
                        "category": "grouped_by_category",
                        "stack": "grouped_by_stack",
                        "engine": "grouped_by_engine",
                    }[by]
                    print(json.dumps(report.get(key), indent=2))
        return 0 if report.get("ok") else 1

    if args.cmd == "evidence":
        from .services.assessment import service as _svc

        result = _svc.get_evidence(args.assessment_id)
        if not result.get("ok") and not result.get("success"):
            print(result.get("error") or "not_found", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            items = result.get("evidence") or result.get("items") or []
            print(f"assessment={args.assessment_id} evidence_rows={len(items)}")
            for row in items[:40]:
                print(f"  {row}")
        return 0

    if args.cmd == "manual":
        if args.manual_cmd == "list":
            from .manual_workflow import list_manual_workflow

            try:
                result = list_manual_workflow(args.assessment_id)
            except KeyError:
                print("not_found", file=sys.stderr)
                return 1
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"manual_items={result['count']} assessment={result['assessment_id']}")
                for row in result["items"][:40]:
                    print(
                        f"  {row['check_id']} status={row['status']} "
                        f"workflow={row['workflow_state']}"
                    )
            return 0
        if args.manual_cmd == "show":
            from .manual_workflow import enrich_manual_procedure

            proc = enrich_manual_procedure(args.catalog_ref)
            if not proc.get("ok"):
                # fall through to legacy matrix lookup
                pass
            else:
                print(json.dumps(proc, indent=2))
                return 0
            matrix = build_implementation_matrix()
            ref = args.catalog_ref.strip()
            proc = None
            if ref.lower().startswith("checklist."):
                cid = int(ref.split(".", 1)[1])
                for row in matrix["checklist_70"]["items"]:
                    if row["catalog_id"] == cid:
                        proc = row["procedure"]
                        break
            elif ref.lower().startswith("wstg."):
                wid = ref.split(".", 1)[1].upper()
                for row in matrix["wstg_136"]["items"]:
                    if str(row["catalog_id"]).upper() == wid:
                        proc = row["procedure"]
                        break
            else:
                print("catalog_ref must be checklist.<id> or wstg.<WSTG-ID>", file=sys.stderr)
                return 2
            if not proc:
                print("not_found", file=sys.stderr)
                return 1
            print(json.dumps(proc, indent=2))
            return 0
        if args.manual_cmd == "pending":
            try:
                result = list_pending_manual(args.assessment_id)
            except KeyError:
                print("not_found", file=sys.stderr)
                return 1
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"pending_manual={result['pending_count']} assessment={result['assessment_id']}")
                for row in result["pending"][:40]:
                    print(f"  {row['check_id']}: {row['title']}")
                if result["pending_count"] > 40:
                    print(f"  ... {result['pending_count'] - 40} more")
            return 0
        if args.manual_cmd == "submit":
            try:
                a = submit_manual_result(
                    args.assessment_id,
                    args.check_id,
                    args.status,
                    evidence=args.evidence,
                    notes=args.notes,
                    submitted_by=args.by,
                )
            except KeyError as exc:
                print(f"not_found: {exc}", file=sys.stderr)
                return 1
            except ValueError as exc:
                print(str(exc), file=sys.stderr)
                return 2
            if args.json:
                print(json.dumps(a.to_dict(), indent=2))
            else:
                print(f"updated {args.check_id} -> {args.status} assessment={a.id}")
            return 0
        return 1

    if args.cmd == "compare":
        try:
            result = compare_assessments(args.assessment_a, args.assessment_b)
        except KeyError as exc:
            print(f"not_found: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(
                f"compare risk_delta={result['risk_delta']} "
                f"changed={len(result['changed'])}"
            )
            for row in result["changed"][:40]:
                print(f"  {row['check_id']}: {row['from']} -> {row['to']}")
            if len(result["changed"]) > 40:
                print(f"  ... {len(result['changed']) - 40} more")
        return 0

    if args.cmd == "risk":
        from .services.assessment import service as _risk_svc

        risk_cmd = getattr(args, "risk_cmd", None)
        # Bare form: security-coach risk <assessment-id>
        if not risk_cmd and getattr(args, "assessment_id_positional", None):
            risk_cmd = "overview"
            assessment_id = args.assessment_id_positional
        elif risk_cmd == "overview":
            assessment_id = args.assessment_id
        elif risk_cmd in (
            "findings",
            "correlations",
            "duplicates",
            "attack-paths",
            "fix-priority",
        ):
            assessment_id = args.assessment_id
        elif risk_cmd == "compare":
            result = _risk_svc.compare_risk_snapshots(args.old_id, args.new_id)
            print(json.dumps(result, indent=2))
            return 0 if result.get("ok") or result.get("success") else 1
        elif risk_cmd == "explain":
            result = _risk_svc.explain_risk_score(args.assessment_id, args.finding_id)
            print(json.dumps(result, indent=2))
            return 0 if result.get("ok") or result.get("success") else 1
        else:
            print(
                "usage: security-coach risk <assessment-id> | "
                "risk overview|findings|correlations|duplicates|attack-paths|fix-priority|compare|explain",
                file=sys.stderr,
            )
            return 2

        rebuild = bool(getattr(args, "rebuild", False))
        offset = int(getattr(args, "offset", 0) or 0)
        limit = int(getattr(args, "limit", 50) or 50)
        if risk_cmd == "overview":
            result = _risk_svc.get_risk_overview(assessment_id, rebuild=rebuild)
        elif risk_cmd == "findings":
            from .risk.service import get_risk_slice

            result = get_risk_slice(
                assessment_id, slice_name="findings", offset=offset, limit=limit, rebuild=rebuild
            )
        elif risk_cmd == "correlations":
            result = _risk_svc.get_correlations(
                assessment_id, offset=offset, limit=limit, rebuild=rebuild
            )
        elif risk_cmd == "duplicates":
            result = _risk_svc.get_duplicate_groups(
                assessment_id, offset=offset, limit=limit, rebuild=rebuild
            )
        elif risk_cmd == "attack-paths":
            result = _risk_svc.get_attack_paths(
                assessment_id, offset=offset, limit=limit, rebuild=rebuild
            )
        elif risk_cmd == "fix-priority":
            result = _risk_svc.get_remediation_priorities(
                assessment_id, offset=offset, limit=limit, rebuild=rebuild
            )
        else:
            result = {"ok": False, "error": "unsupported"}

        if args.json or risk_cmd != "overview":
            print(json.dumps(result, indent=2))
        else:
            summary = result.get("summary") or {}
            print(
                f"assessment={assessment_id} model={result.get('scoring_model_version')} "
                f"paths={summary.get('attack_path_count')} "
                f"correlations={summary.get('correlation_count')} "
                f"dup_groups={summary.get('duplicate_group_count')}"
            )
            print("Use --json for full snapshot details.")
        return 0 if result.get("ok") or result.get("success") else 1

    if args.cmd == "assess-repo":
        from .static import run_repo_assessment

        try:
            a = run_repo_assessment(
                args.repo_path,
                authorized_by=args.by,
                mode=args.mode,
                profile=getattr(args, "profile", "comprehensive") or "comprehensive",
            )
        except FileNotFoundError as exc:
            print(f"repo_not_found: {exc}", file=sys.stderr)
            return 2
        save_assessment(a)
        if args.json:
            print(json.dumps(a.to_dict(), indent=2))
        else:
            _print_assessment(a, show_catalog=True)
        return 0

    if args.cmd == "assess-project":
        from .static.runner import run_project_assessment

        try:
            a = run_project_assessment(
                repo_path=args.repo,
                target_url=args.url,
                authorized_by=args.by,
                mode=args.mode,
                allow_private=args.allow_private,
            )
        except ValueError as exc:
            print(f"invalid: {exc}", file=sys.stderr)
            return 2
        except ScopeError as exc:
            print(f"scope_denied: {exc}", file=sys.stderr)
            return 2
        save_assessment(a)
        if args.json:
            print(json.dumps(a.to_dict(), indent=2))
        else:
            _print_assessment(a, show_catalog=True)
        return 0

    if args.cmd == "status":
        a = get_assessment(args.assessment_id)
        if not a:
            print("not_found", file=sys.stderr)
            return 1
        secured = (a.meta or {}).get("secured") or {}
        if args.json:
            print(json.dumps({"ok": True, "assessment_id": a.id, "secured": secured}, indent=2))
        else:
            print(
                f"badge={secured.get('badge')} secured={secured.get('secured')} "
                f"closed={secured.get('closed')}/{secured.get('total_206')} open={secured.get('open')}"
            )
        return 0

    if args.cmd == "fix-queue":
        from .secured import build_fix_queue

        a = get_assessment(args.assessment_id)
        if not a:
            print("not_found", file=sys.stderr)
            return 1
        q = build_fix_queue(a, limit=args.limit)
        if args.json:
            print(json.dumps(q, indent=2))
        else:
            print(f"open={q.get('open_count')} badge={(q.get('secured') or {}).get('badge')}")
            for item in q.get("items") or []:
                print(f"  [{item['status']}] {item['check_id']}: {item['how_to_fix'][:100]}")
        return 0

    if args.cmd == "explain":
        from .attack_paths import explain_by_check_id

        a = get_assessment(args.assessment_id)
        if not a:
            print("not_found", file=sys.stderr)
            return 1
        expl = explain_by_check_id(a.findings, args.check_id)
        if not expl.get("ok"):
            print("finding_not_found", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(expl, indent=2))
        else:
            for k, v in (expl.get("attack_path") or {}).items():
                print(f"{k}: {v}")
        return 0

    if args.cmd == "catalog" and getattr(args, "catalog_cmd", None) == "validate":
        from .catalog_validate import validate_catalogs

        result = validate_catalogs()
        print(json.dumps(result, indent=2))
        return 0 if result.get("ok") else 2

    if args.cmd == "catalog" and getattr(args, "catalog_cmd", None) == "show":
        from .core.control_intelligence import get_control

        ctrl = get_control(args.control_id)
        if not ctrl:
            print("not_found", file=sys.stderr)
            return 1
        print(json.dumps(ctrl, indent=2))
        return 0

    if args.cmd == "config":
        from .config import load_config, validate_config

        cfg = load_config()
        errs = validate_config(cfg)
        payload = {"ok": not errs, "config": cfg.to_public_dict(), "errors": errs}
        print(json.dumps(payload, indent=2) if args.json else json.dumps(payload, indent=2))
        return 0 if not errs else 2

    if args.cmd == "doctor":
        from .catalog_validate import validate_catalogs
        from .config import load_config, validate_config
        from .backup import integrity_check

        cfg = load_config()
        cat = validate_catalogs()
        db = integrity_check(path=cfg.db_path)
        payload = {
            "ok": bool(cat.get("ok")) and not validate_config(cfg) and bool(db.get("ok") or db.get("error") == "db_missing"),
            "package_version": cfg.package_version,
            "python": sys.version.split()[0],
            "config": cfg.to_public_dict(),
            "catalog_ok": bool(cat.get("ok")),
            "catalog_totals": {
                "checklist_70": cat.get("checklist_70"),
                "wstg_136": cat.get("wstg_136"),
                "total_206": cat.get("total_206"),
            },
            "database": db,
            "notes": [
                "No secrets are included in doctor output",
                "db_missing is OK on fresh install until first assessment",
            ],
        }
        # Fresh install: missing DB is acceptable
        if db.get("error") == "db_missing":
            payload["ok"] = bool(cat.get("ok")) and not validate_config(cfg)
        print(json.dumps(payload, indent=2))
        return 0 if payload["ok"] else 2

    if args.cmd == "db":
        from .backup import backup_database, integrity_check, restore_database

        if args.db_cmd == "backup":
            result = backup_database(dest=args.dest)
        elif args.db_cmd == "restore":
            result = restore_database(args.backup_file, force=bool(args.force))
        elif args.db_cmd == "integrity":
            result = integrity_check()
        else:
            print("unknown db command", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 0 if result.get("ok") else 1

    if args.cmd == "export":
        a = get_assessment(args.assessment_id)
        if not a:
            print("not_found", file=sys.stderr)
            return 1
        if args.format == "json":
            print(json.dumps(a.to_dict(), indent=2))
        else:
            print(markdown_report(a))
        return 0

    if args.cmd == "assess":
        from .auth_config import build_auth_config, build_credentials, build_roles

        try:
            credentials = build_credentials(
                username=args.auth_user,
                password=args.auth_pass,
                token=args.auth_token,
                auth_json=args.auth_json,
            )
            roles = build_roles(
                role_a_json=args.role_a_json,
                role_b_json=args.role_b_json,
                roles_json=args.roles_json,
            )
            auth_config = build_auth_config(
                login_url=args.login_url,
                logout_url=args.logout_url,
                protected_url=args.authz_protected_url,
                admin_url=args.authz_admin_url,
                object_url_template=args.authz_object_url_template,
                object_id_a=args.object_id_a,
                object_id_b=args.object_id_b,
                api_base=args.api_base,
                api_protected_path=args.api_protected_path,
                api_post_path=args.api_post_path,
            )
            a = run_assessment(
                args.url,
                authorized_by=args.by,
                repo_path=args.repo,
                allow_private=args.allow_private,
                mode=args.mode,
                profile=getattr(args, "profile", "comprehensive") or "comprehensive",
                allow_authenticated=args.allow_authenticated,
                credentials=credentials,
                auth_config=auth_config,
                roles=roles,
                api_base=args.api_base,
                allow_lockout_probe=args.allow_lockout_probe,
                allow_api_probes=getattr(args, "allow_api_probes", False),
            )
        except ScopeError as exc:
            print(f"scope_denied: {exc}", file=sys.stderr)
            print(
                "hint: only http(s) targets; cloud metadata IPs/hosts are always blocked",
                file=sys.stderr,
            )
            return 2
        except FileNotFoundError as exc:
            print(f"config_not_found: {exc}", file=sys.stderr)
            return 2
        except Exception as exc:  # noqa: BLE001
            print(f"assess_failed: {exc}", file=sys.stderr)
            return 1
        save_assessment(a)
        if args.json:
            print(json.dumps(a.to_dict(), indent=2))
        else:
            _print_assessment(a, show_catalog=args.catalog or True)
        return 0

    if args.cmd == "verify":
        from .services.assessment import service as _vsvc
        from .scope import private_targets_allowed
        from .verification.service import verification_service as _vcore

        vcmd = getattr(args, "verify_cmd", None)
        if not vcmd and getattr(args, "assessment_id_positional", None):
            # Bare: security-coach verify <assessment-id>
            try:
                with private_targets_allowed(getattr(args, "allow_private", True)):
                    result = _vsvc.verify(
                        args.assessment_id_positional,
                        authorized_by=getattr(args, "by", "cli"),
                        allow_private=getattr(args, "allow_private", True),
                        authorization_confirmed=getattr(args, "authorization_confirmed", True),
                    )
            except ScopeError as exc:
                print(f"scope_denied: {exc}", file=sys.stderr)
                return 2
            print(json.dumps(result, indent=2) if args.json else json.dumps(result, indent=2))
            return 0 if result.get("ok") or result.get("success") else 1
        if vcmd == "finding":
            result = _vsvc.verify_finding(
                args.assessment, args.finding_id, authorized_by=getattr(args, "by", "cli")
            )
        elif vcmd == "plan":
            result = _vsvc.get_verification_plan(args.assessment, args.finding_id)
        elif vcmd == "status":
            result = _vsvc.get_verification_status(
                args.verification_id, assessment_id=getattr(args, "assessment", None)
            )
        elif vcmd == "history":
            result = _vsvc.get_verification_history(args.assessment, args.finding_id)
        elif vcmd == "regressions":
            result = _vsvc.get_regressions(args.assessment_id, against_id=getattr(args, "against", None))
        elif vcmd == "report":
            result = _vsvc.get_verification_report(
                args.verification_id, assessment_id=getattr(args, "assessment", None)
            )
        elif vcmd == "manual":
            result = _vcore.verify_manual(
                args.assessment,
                args.finding_id,
                accept=not getattr(args, "reject", False),
                reviewer=getattr(args, "by", "cli"),
                reason=getattr(args, "reason", ""),
                evidence=getattr(args, "evidence", ""),
            )
        else:
            print(
                "usage: security-coach verify <assessment-id> | "
                "verify finding|plan|status|history|regressions|report|manual ...",
                file=sys.stderr,
            )
            return 2
        print(json.dumps(result, indent=2))
        return 0 if result.get("ok") or result.get("success") else 1

    if args.cmd == "report":
        a = get_assessment(args.assessment_id)
        if not a:
            print("not_found", file=sys.stderr)
            return 1
        print(markdown_report(a))
        return 0

    if args.cmd == "list":
        for row in list_assessments():
            print(
                f"{row['created_at']}  risk={row['risk_score']}  {row['id']}  {row['target_url']}"
            )
        return 0

    return 1


def _write_coverage_md(path: str, matrix: dict) -> None:
    lines = [
        "# Coverage matrix — Security Coach",
        "",
        "Generated from the implementation registry. "
        "**has_automation** means ≥1 safe probe maps to the entry; "
        "it does **not** mean the full WSTG case is complete.",
        "",
        f"- Checklist-70: **{matrix['checklist_70']['total']}** entries "
        f"({matrix['checklist_70']['with_automation']} with automation, "
        f"{matrix['checklist_70']['manual_only']} manual-only)",
        f"- WSTG-136: **{matrix['wstg_136']['total']}** entries "
        f"({matrix['wstg_136']['with_automation']} with automation, "
        f"{matrix['wstg_136']['manual_only']} manual-only)",
        "",
        matrix["note"],
        "",
        "## Checklist-70",
        "",
        "| ID | Title | Workflow | Automated checks |",
        "|----|-------|----------|------------------|",
    ]
    for r in matrix["checklist_70"]["items"]:
        autos = ", ".join(r["automated_checks"]) or "—"
        lines.append(
            f"| {r['catalog_id']} | {r['title']} | {r['workflow']} | `{autos}` |"
        )
    lines.extend(
        [
            "",
            "## WSTG-136",
            "",
            "| ID | Category | Title | Workflow | Automated checks |",
            "|----|----------|-------|----------|------------------|",
        ]
    )
    for r in matrix["wstg_136"]["items"]:
        autos = ", ".join(r["automated_checks"]) or "—"
        lines.append(
            f"| {r['catalog_id']} | {r['category']} | {r['title']} | "
            f"{r['workflow']} | `{autos}` |"
        )
    lines.append("")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


if __name__ == "__main__":
    raise SystemExit(main())
