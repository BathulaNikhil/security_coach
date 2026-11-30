"""CLI: assess | verify | report | matrix | manual | compare — shared engine, no web UI."""

from __future__ import annotations

import argparse
import json
import os
import sys

from .allowlist_runtime import authorize_host, list_runtime_entries
from .catalog_matrix import build_implementation_matrix
from .manual_submit import compare_assessments, list_pending_manual, submit_manual_result
from .remediate import markdown_report
from .runner import run_assessment
from .scope import ScopeError, list_effective_allowlist
from .store import get_assessment, list_assessments, save_assessment
from .verify import verify_assessment


def _print_assessment(a, *, show_catalog: bool) -> None:
    layers = (a.meta or {}).get("layers") or {}
    summary = a.to_dict().get("summary") or {}
    print(
        f"assessment_id={a.id} risk={a.risk_score} mode={(a.meta or {}).get('mode', 'auto')} "
        f"auto={layers.get('mvp_probes', '?')} manual={layers.get('manual_guides', 0)} "
        f"checklist70={layers.get('checklist_70', '?')} wstg136={layers.get('wstg_136', '?')}"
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

    p_assess = sub.add_parser("assess", help="Assess a URL (authorize with --authorize)")
    p_assess.add_argument("url")
    p_assess.add_argument(
        "--by",
        default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli",
    )
    p_assess.add_argument("--repo", default=None, help="Local repo path for stack detection")
    p_assess.add_argument(
        "--authorize",
        action="store_true",
        help="Add this URL's host to the runtime allowlist before assessing",
    )
    p_assess.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow loopback/private IPs (local labs)",
    )
    p_assess.add_argument(
        "--mode",
        choices=("auto", "full"),
        default="auto",
        help="auto=probes only; full=probes + guided Manual findings for uncovered catalog entries",
    )
    p_assess.add_argument(
        "--allow-authenticated",
        action="store_true",
        help="Enable gated auth/session/authz modules (requires test credentials/roles)",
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

    p_auth = sub.add_parser("authorize", help="Authorize a host/URL for future assessments")
    p_auth.add_argument("host_or_url")
    p_auth.add_argument(
        "--by",
        default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli",
    )

    p_allow = sub.add_parser("allowlist", help="Show effective allowlist")

    p_verify = sub.add_parser("verify", help="Re-run failed automated checks for an assessment id")
    p_verify.add_argument("assessment_id")
    p_verify.add_argument(
        "--by",
        default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli",
    )
    p_verify.add_argument("--allow-private", action="store_true")
    p_verify.add_argument("--json", action="store_true")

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

    args = parser.parse_args(argv)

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

    if args.cmd == "manual":
        if args.manual_cmd == "show":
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

    if args.cmd == "authorize":
        try:
            result = authorize_host(args.host_or_url, authorized_by=args.by)
        except ScopeError as exc:
            print(f"scope_denied: {exc}", file=sys.stderr)
            return 2
        print(f"authorized host={result['host']} created={result.get('created')}")
        return 0

    if args.cmd == "allowlist":
        print("## effective")
        for h in list_effective_allowlist():
            print(h)
        print("## runtime")
        for e in list_runtime_entries():
            print(f"{e.get('host')}  by={e.get('authorized_by')}  at={e.get('created_at')}")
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
                authorize=args.authorize,
                allow_private=args.allow_private,
                mode=args.mode,
                allow_authenticated=args.allow_authenticated,
                credentials=credentials,
                auth_config=auth_config,
                roles=roles,
                api_base=args.api_base,
                allow_lockout_probe=args.allow_lockout_probe,
            )
        except ScopeError as exc:
            print(f"scope_denied: {exc}", file=sys.stderr)
            print(
                "hint: re-run with --authorize (and --allow-private for localhost)",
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
        from .scope import private_targets_allowed

        try:
            with private_targets_allowed(args.allow_private):
                a = verify_assessment(args.assessment_id, authorized_by=args.by)
        except KeyError:
            print("not_found", file=sys.stderr)
            return 1
        except ScopeError as exc:
            print(f"scope_denied: {exc}", file=sys.stderr)
            return 2
        save_assessment(a)
        if args.json:
            print(json.dumps(a.to_dict(), indent=2))
        else:
            print(f"verified id={a.id} risk={a.risk_score}")
            _print_assessment(a, show_catalog=True)
        return 0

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
