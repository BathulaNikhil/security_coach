"""CLI: assess | verify | report | matrix | manual | compare — shared engine, no web UI."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .catalog_matrix import build_implementation_matrix
from .manual_submit import list_pending_manual, submit_manual_result
from .remediate import markdown_report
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
        "--authorization-confirmed",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Confirm authorization to test this target. "
            "Omit = CLI soft-attestation (operator invoked the command); "
            "use --no-authorization-confirmed to refuse."
        ),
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
    p_assess.add_argument(
        "--confirm-test-accounts",
        action="store_true",
        help="Confirm supplied accounts are authorized synthetic/test identities (required for auth modules)",
    )
    p_assess.add_argument("--auth-user", default=None)
    p_assess.add_argument("--auth-pass", default=None)
    p_assess.add_argument("--auth-token", default=None)
    p_assess.add_argument("--auth-json", default=None, help="Local JSON with username/password/token")
    p_assess.add_argument(
        "--identities-json",
        default=None,
        help="Multi-identity/tenant test config (secrets in-memory only; never stored in SQLite)",
    )
    p_assess.add_argument("--login-url", default=None)
    p_assess.add_argument("--logout-url", default=None)
    p_assess.add_argument("--authz-protected-url", default=None)
    p_assess.add_argument("--authz-admin-url", default=None)
    p_assess.add_argument("--authz-object-url-template", default=None)
    p_assess.add_argument("--tenant-object-url-template", default=None)
    p_assess.add_argument("--tenant-id-a", default=None)
    p_assess.add_argument("--tenant-id-b", default=None)
    p_assess.add_argument("--object-id-a", default=None)
    p_assess.add_argument("--object-id-b", default=None)
    p_assess.add_argument("--role-a-json", default=None)
    p_assess.add_argument("--role-b-json", default=None)
    p_assess.add_argument("--roles-json", default=None)
    p_assess.add_argument("--api-base", default=None)
    p_assess.add_argument("--api-protected-path", default=None)
    p_assess.add_argument("--api-post-path", default=None)
    p_assess.add_argument(
        "--openapi",
        default=None,
        help="Path to OpenAPI 3.x JSON (YAML needs optional PyYAML)",
    )
    p_assess.add_argument(
        "--allow-api-write-tests",
        action="store_true",
        help="Enable gated synthetic write tests (requires test_environment + cleanup bodies)",
    )
    p_assess.add_argument(
        "--allow-browser",
        action="store_true",
        help="Enable opt-in client-side / browser probes (passive HTTP+DOM; Playwright optional)",
    )
    p_assess.add_argument(
        "--prefer-playwright",
        action="store_true",
        help="Use Playwright Chromium when security-coach[browser] is installed",
    )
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
    p_verify.add_argument(
        "--authorization-confirmed",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Confirm authorization for URL re-probes. "
            "Omit = CLI soft-attestation; use --no-authorization-confirmed to refuse."
        ),
    )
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
    p_vm_dec = p_vm.add_mutually_exclusive_group()
    p_vm_dec.add_argument(
        "--accept",
        action="store_true",
        help="Accept manual verification (default if neither flag is set)",
    )
    p_vm_dec.add_argument("--reject", action="store_true", help="Reject manual verification")
    p_vm.add_argument("--evidence", default="")
    p_vm.add_argument("--reason", default="")
    p_vm.add_argument("--by", default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli")
    p_vm.add_argument("--json", action="store_true")
    # Phase 18 — scenario replay
    p_vsc = vsub.add_parser("scenarios", help="List replayable Phase 16/17 scenarios")
    p_vsc.add_argument("assessment_id")
    p_vsc.add_argument("--json", action="store_true")
    p_vins = vsub.add_parser("inspect", help="Inspect a scenario for replay eligibility")
    p_vins.add_argument("scenario_id")
    p_vins.add_argument("--assessment", required=True)
    p_vins.add_argument("--json", action="store_true")
    p_vreplay = vsub.add_parser("replay", help="Replay an authorized scenario")
    p_vreplay.add_argument("scenario_id")
    p_vreplay.add_argument("--assessment", required=True)
    p_vreplay.add_argument("--by", default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli")
    p_vreplay.add_argument(
        "--allow-private",
        action=argparse.BooleanOptionalAction,
        default=True,
    )
    p_vreplay.add_argument(
        "--authorization-confirmed",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Confirm authorization to replay against the live target. "
            "Omit = CLI soft-attestation; use --no-authorization-confirmed to refuse."
        ),
    )
    p_vreplay.add_argument("--allow-browser", action="store_true", default=None)
    p_vreplay.add_argument("--allow-api-probes", action="store_true", default=None)
    p_vreplay.add_argument("--json", action="store_true")
    p_vcmp = vsub.add_parser("compare", help="Compare original vs latest replay evidence")
    p_vcmp.add_argument("scenario_id")
    p_vcmp.add_argument("--assessment", required=True)
    p_vcmp.add_argument("--json", action="store_true")
    p_vsrh = vsub.add_parser("scenario-history", help="Scenario replay history for an assessment")
    p_vsrh.add_argument("assessment_id")
    p_vsrh.add_argument("--limit", type=int, default=50)
    p_vsrh.add_argument("--json", action="store_true")

    p_report = sub.add_parser("report", help="Print markdown report (includes catalog coverage)")
    p_report.add_argument("assessment_id")

    sub.add_parser("list", help="List recent assessments")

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

    p_auth = sub.add_parser(
        "auth-prereq",
        help="Inspect authenticated testing prerequisites (no secrets printed)",
    )
    p_auth.add_argument("--allow-authenticated", action="store_true")
    p_auth.add_argument("--confirm-test-accounts", action="store_true")
    p_auth.add_argument("--auth-user", default=None)
    p_auth.add_argument("--auth-pass", default=None)
    p_auth.add_argument("--auth-token", default=None)
    p_auth.add_argument("--auth-json", default=None)
    p_auth.add_argument("--identities-json", default=None)
    p_auth.add_argument("--roles-json", default=None)
    p_auth.add_argument("--role-a-json", default=None)
    p_auth.add_argument("--role-b-json", default=None)
    p_auth.add_argument("--login-url", default=None)
    p_auth.add_argument("--logout-url", default=None)
    p_auth.add_argument("--authz-protected-url", default=None)
    p_auth.add_argument("--authz-admin-url", default=None)
    p_auth.add_argument("--authz-object-url-template", default=None)
    p_auth.add_argument("--tenant-object-url-template", default=None)
    p_auth.add_argument("--tenant-id-a", default=None)
    p_auth.add_argument("--tenant-id-b", default=None)
    p_auth.add_argument("--object-id-b", default=None)
    p_auth.add_argument("--json", action="store_true")

    p_oa = sub.add_parser("openapi", help="OpenAPI import / inventory (Phase 15)")
    oa_sub = p_oa.add_subparsers(dest="openapi_cmd")
    p_oa_val = oa_sub.add_parser("validate", help="Validate OpenAPI document (no external $ref fetch)")
    p_oa_val.add_argument("path")
    p_oa_val.add_argument("--json", action="store_true")
    p_oa_inv = oa_sub.add_parser("inventory", help="Print normalized operation inventory")
    p_oa_inv.add_argument("path")
    p_oa_inv.add_argument("--json", action="store_true")
    p_oa_inv.add_argument("--limit", type=int, default=30)

    p_inj = sub.add_parser("inject", help="Safe injection input discovery (Phase 16)")
    inj_sub = p_inj.add_subparsers(dest="inject_cmd")
    p_inj_disc = inj_sub.add_parser("discover", help="Discover inputs from OpenAPI (no live probes)")
    p_inj_disc.add_argument("path", help="OpenAPI JSON/YAML path")
    p_inj_disc.add_argument("--json", action="store_true")
    p_inj_disc.add_argument("--limit", type=int, default=40)
    p_busl = sub.add_parser("busl", help="Business-logic policy inspection (Phase 16)")
    busl_sub = p_busl.add_subparsers(dest="busl_cmd")
    p_busl_pol = busl_sub.add_parser("policy", help="Validate/show business_logic policy JSON file")
    p_busl_pol.add_argument("path")
    p_busl_pol.add_argument("--json", action="store_true")

    p_br = sub.add_parser("browser", help="Client-side / browser assessment helpers (Phase 17)")
    br_sub = p_br.add_subparsers(dest="browser_cmd")
    p_br_disc = br_sub.add_parser("discover", help="Passive client-side discovery for a URL")
    p_br_disc.add_argument("url")
    p_br_disc.add_argument("--json", action="store_true")
    p_br_disc.add_argument(
        "--allow-private",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Allow loopback/private IPs (default: on). Use --no-allow-private to deny.",
    )
    p_br_insp = br_sub.add_parser("inspect", help="Run passive browser assessment summary")
    p_br_insp.add_argument("url")
    p_br_insp.add_argument("--json", action="store_true")
    p_br_insp.add_argument("--prefer-playwright", action="store_true")

    p_rem = sub.add_parser("remediate", help="Phase 19 intelligent remediation (proposals only)")
    rem_sub = p_rem.add_subparsers(dest="remediate_cmd")
    p_rem_list = rem_sub.add_parser("list", help="List remediation records for an assessment")
    p_rem_list.add_argument("assessment_id")
    p_rem_list.add_argument("--json", action="store_true")
    p_rem_insp = rem_sub.add_parser("inspect", help="Inspect a remediation record")
    p_rem_insp.add_argument("remediation_id")
    p_rem_insp.add_argument("--assessment", required=True)
    p_rem_insp.add_argument("--json", action="store_true")
    p_rem_gen = rem_sub.add_parser("generate", help="Generate remediation guidance for a finding")
    p_rem_gen.add_argument("finding_id")
    p_rem_gen.add_argument("--assessment", required=True)
    p_rem_gen.add_argument("--repo", default=None, help="Optional local repo for source attribution")
    p_rem_gen.add_argument("--allow-ai", action="store_true", help="Enable local template/AI provider")
    p_rem_gen.add_argument(
        "--share-external",
        action="store_true",
        help="Consent to external AI share (still requires SECURITY_COACH_AI_ENABLED)",
    )
    p_rem_gen.add_argument("--ai-provider", default=None)
    p_rem_gen.add_argument("--json", action="store_true")
    p_rem_hist = rem_sub.add_parser("history", help="Remediation / patch / decision history")
    p_rem_hist.add_argument("assessment_id")
    p_rem_hist.add_argument("--limit", type=int, default=50)
    p_rem_hist.add_argument("--json", action="store_true")
    p_rem_link = rem_sub.add_parser("verify-plan", help="Phase 18 verification linkage for a remediation")
    p_rem_link.add_argument("remediation_id")
    p_rem_link.add_argument("--assessment", required=True)
    p_rem_link.add_argument("--json", action="store_true")
    p_rem_ver = rem_sub.add_parser("verify", help="Isolated apply + optional Phase 18 replay report")
    p_rem_ver.add_argument("remediation_id")
    p_rem_ver.add_argument("--assessment", required=True)
    p_rem_ver.add_argument("--authorization-confirmed", action="store_true")
    p_rem_ver.add_argument("--allow-browser", action="store_true", default=None)
    p_rem_ver.add_argument("--no-replay", action="store_true")
    p_rem_ver.add_argument("--by", default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli")
    p_rem_ver.add_argument("--json", action="store_true")
    p_rem_rep = rem_sub.add_parser("report", help="Lifecycle report for a remediation")
    p_rem_rep.add_argument("remediation_id")
    p_rem_rep.add_argument("--assessment", required=True)
    p_rem_rep.add_argument("--json", action="store_true")

    p_ws = sub.add_parser("workspace", help="Phase 20 isolated patch workspaces")
    ws_sub = p_ws.add_subparsers(dest="workspace_cmd")
    p_wsc = ws_sub.add_parser("create", help="Create isolated directory copy of a repo")
    p_wsc.add_argument("--repo", required=True)
    p_wsc.add_argument("--assessment", default=None)
    p_wsc.add_argument("--patch", default=None)
    p_wsc.add_argument("--by", default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli")
    p_wsc.add_argument("--json", action="store_true")
    p_wsi = ws_sub.add_parser("inspect", help="Inspect a workspace")
    p_wsi.add_argument("workspace_id")
    p_wsi.add_argument("--json", action="store_true")
    p_wsl = ws_sub.add_parser("list", help="List workspaces")
    p_wsl.add_argument("--limit", type=int, default=50)
    p_wsl.add_argument("--json", action="store_true")
    p_wsclean = ws_sub.add_parser("cleanup", help="Delete isolated workspace (not original repo)")
    p_wsclean.add_argument("workspace_id")
    p_wsclean.add_argument("--confirm-cleanup", action="store_true")
    p_wsclean.add_argument("--assessment", default=None)
    p_wsclean.add_argument("--by", default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli")
    p_wsclean.add_argument("--json", action="store_true")

    p_patch = sub.add_parser("patch", help="Phase 19/20 patch proposals and isolated apply")
    patch_sub = p_patch.add_subparsers(dest="patch_cmd")
    p_pg = patch_sub.add_parser("generate", help="Generate a patch proposal for a remediation")
    p_pg.add_argument("remediation_id")
    p_pg.add_argument("--assessment", required=True)
    p_pg.add_argument("--repo", default=None)
    p_pg.add_argument("--mode", choices=("DETERMINISTIC", "AI_ASSISTED", "MANUAL_GUIDANCE"), default=None)
    p_pg.add_argument("--allow-ai", action="store_true")
    p_pg.add_argument("--share-external", action="store_true")
    p_pg.add_argument("--ai-provider", default=None)
    p_pg.add_argument("--json", action="store_true")
    p_pi = patch_sub.add_parser("inspect", help="Inspect a patch proposal / diff")
    p_pi.add_argument("patch_id")
    p_pi.add_argument("--assessment", required=True)
    p_pi.add_argument("--json", action="store_true")
    p_pprev = patch_sub.add_parser("preview", help="Preview patch without applying")
    p_pprev.add_argument("patch_id")
    p_pprev.add_argument("--assessment", required=True)
    p_pprev.add_argument("--json", action="store_true")
    p_pv = patch_sub.add_parser("validate", help="Validate a patch proposal (static; no repo hooks)")
    p_pv.add_argument("patch_id")
    p_pv.add_argument("--assessment", required=True)
    p_pv.add_argument("--repo", default=None)
    p_pv.add_argument("--allow-run-tests", action="store_true", help="Recorded refusal — tests not executed")
    p_pv.add_argument("--json", action="store_true")
    p_pa = patch_sub.add_parser("approve", help="Record human approval (does not apply patch)")
    p_pa.add_argument("patch_id")
    p_pa.add_argument("--assessment", required=True)
    p_pa.add_argument("--by", default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli")
    p_pa.add_argument("--notes", default="")
    p_pa.add_argument("--json", action="store_true")
    p_pr = patch_sub.add_parser("reject", help="Record human rejection")
    p_pr.add_argument("patch_id")
    p_pr.add_argument("--assessment", required=True)
    p_pr.add_argument("--by", default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli")
    p_pr.add_argument("--notes", default="")
    p_pr.add_argument("--json", action="store_true")
    p_papp = patch_sub.add_parser("apply", help="Apply approved patch in isolated workspace only")
    p_papp.add_argument("patch_id")
    p_papp.add_argument("--assessment", required=True)
    p_papp.add_argument("--workspace", required=True)
    p_papp.add_argument("--confirm-apply", action="store_true")
    p_papp.add_argument("--by", default=os.environ.get("USER") or os.environ.get("USERNAME") or "cli")
    p_papp.add_argument("--json", action="store_true")
    p_pvh = patch_sub.add_parser("validation-history", help="Validation history for a patch")
    p_pvh.add_argument("patch_id")
    p_pvh.add_argument("--assessment", required=True)
    p_pvh.add_argument("--json", action="store_true")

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
        help=(
            "Static rule profile (not a full commercial SAST). "
            "quick omits injection rules; standard adds Python/JS heuristics; "
            "comprehensive adds Java/taint. Absent finding ≠ Pass for excluded rules — "
            "see assessment meta profile_limitations."
        ),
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

    p_beta = sub.add_parser("beta", help="Phase 23 Beta pilot: feedback + support bundles")
    beta_sub = p_beta.add_subparsers(dest="beta_cmd")
    p_beta_fb = beta_sub.add_parser("feedback", help="Record local Beta feedback (never uploads)")
    p_beta_fb.add_argument("--summary", required=True)
    p_beta_fb.add_argument("--details", default="")
    p_beta_fb.add_argument(
        "--class",
        dest="issue_class",
        default=None,
        choices=(
            "false_positive",
            "false_negative",
            "crash",
            "ux",
            "docs",
            "performance",
            "security_concern",
            "other",
        ),
    )
    p_beta_fb.add_argument("--assessment", default=None)
    p_beta_fb.add_argument("--command", default=None)
    p_beta_fb.add_argument("--by", default=os.environ.get("USER") or os.environ.get("USERNAME") or "beta")
    p_beta_fb.add_argument("--contact", default="", help="Optional contact (redacted in file)")
    p_beta_fb.add_argument("--json", action="store_true")
    p_beta_sb = beta_sub.add_parser(
        "support-bundle",
        help="Write privacy-safe local diagnostics JSON (no secrets / no upload)",
    )
    p_beta_sb.add_argument("--assessment", default=None)
    p_beta_sb.add_argument("--note", default="")
    p_beta_sb.add_argument("--json", action="store_true")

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
        from .services.assessment import service as _cmp_svc

        result = _cmp_svc.compare(args.assessment_a, args.assessment_b)
        if not result.get("ok"):
            print(f"not_found: {result.get('detail') or result.get('error')}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            changed = result.get("changed") or []
            print(
                f"compare risk_delta={result.get('risk_delta', 0)} "
                f"changed={len(changed)}"
            )
            for row in changed[:40]:
                print(f"  {row['check_id']}: {row['from']} -> {row['to']}")
            if len(changed) > 40:
                print(f"  ... {len(changed) - 40} more")
            summary = result.get("summary") or {}
            if summary:
                print(
                    "rich "
                    f"new={summary.get('new', 0)} "
                    f"resolved={summary.get('resolved', 0)} "
                    f"persistent={summary.get('persistent', 0)} "
                    f"absent_not_resolved={summary.get('absent_not_resolved', 0)}"
                )
        return 0

    if args.cmd == "auth-prereq":
        from .auth_config import build_auth_config, build_credentials, build_roles
        from .auth_identities import auth_prerequisites_report, merge_identity_config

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
                object_id_b=args.object_id_b,
                tenant_object_url_template=args.tenant_object_url_template,
                tenant_id_a=args.tenant_id_a,
                tenant_id_b=args.tenant_id_b,
                authorized_test_accounts=bool(args.confirm_test_accounts),
            )
            credentials, roles, auth_config = merge_identity_config(
                identities_json=args.identities_json,
                roles=roles,
                auth_config=auth_config,
                credentials=credentials,
                confirm_test_accounts=bool(args.confirm_test_accounts),
            )
        except FileNotFoundError as exc:
            print(f"config_not_found: {exc}", file=sys.stderr)
            return 2
        report = auth_prerequisites_report(
            allow_authenticated=bool(args.allow_authenticated),
            credentials=credentials,
            roles=roles,
            auth_config=auth_config,
        )
        # Never echo credential values
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"auth_prereq ok={report['ok']} missing={report['missing']}")
            for name, ready in (report.get("scenario_readiness") or {}).items():
                print(f"  scenario.{name}: {'ready' if ready else 'incomplete'}")
            for iid, meta in (report.get("identity_refs") or {}).items():
                print(
                    f"  identity.{iid}: role={meta.get('role')} tenant={meta.get('tenant_id')} "
                    f"material={'yes' if meta.get('has_auth_material') else 'no'}"
                )
        return 0 if report["ok"] else 1

    if args.cmd == "openapi":
        from .openapi import OpenAPIParseError, build_operation_inventory, load_openapi_document

        cmd = getattr(args, "openapi_cmd", None)
        if cmd not in ("validate", "inventory"):
            print("usage: security-coach openapi {validate,inventory} <path>", file=sys.stderr)
            return 2
        try:
            doc = load_openapi_document(args.path)
            inv = build_operation_inventory(doc)
        except OpenAPIParseError as exc:
            print(f"openapi_error: {exc}", file=sys.stderr)
            return 1
        except OSError as exc:
            print(f"openapi_io: {exc}", file=sys.stderr)
            return 2
        if cmd == "validate":
            payload = {
                "ok": True,
                "fingerprint": inv.get("fingerprint"),
                "openapi_version": inv.get("openapi_version"),
                "title": inv.get("title"),
                "operation_count": inv.get("operation_count"),
                "counts": inv.get("counts"),
                "unsupported": inv.get("unsupported"),
                "limitation": inv.get("limitation"),
            }
            print(json.dumps(payload, indent=2) if args.json else (
                f"openapi ok version={payload['openapi_version']} "
                f"ops={payload['operation_count']} fp={payload['fingerprint']}"
            ))
            return 0
        ops = (inv.get("operations") or [])[: max(1, int(args.limit))]
        if args.json:
            print(json.dumps({**inv, "operations": ops}, indent=2))
        else:
            print(
                f"openapi inventory ops={inv.get('operation_count')} "
                f"auth_declared={inv.get('counts', {}).get('auth_declared')}"
            )
            for op in ops:
                flag = "auth" if op.get("requires_auth_declared") else "public"
                print(f"  {op.get('method')} {op.get('path')} [{flag}]")
        return 0

    if args.cmd == "inject":
        from .injection.discovery import merge_discovered_inputs
        from .injection.scenarios import build_injection_scenarios
        from .openapi import OpenAPIParseError, build_operation_inventory, load_openapi_document

        if getattr(args, "inject_cmd", None) != "discover":
            print("usage: security-coach inject discover <openapi-path>", file=sys.stderr)
            return 2
        try:
            doc = load_openapi_document(args.path)
            inv = build_operation_inventory(doc)
        except (OpenAPIParseError, OSError) as exc:
            print(f"inject_error: {exc}", file=sys.stderr)
            return 1
        merged = merge_discovered_inputs(inv, None)
        scenarios = build_injection_scenarios(merged.get("inputs") or [], limit=12)
        payload = {
            "ok": True,
            "input_count": merged.get("input_count"),
            "sources": merged.get("sources"),
            "inputs": (merged.get("inputs") or [])[: max(1, int(args.limit))],
            "scenario_count": len(scenarios),
            "scenario_fingerprints": [s.get("fingerprint") for s in scenarios],
            "limitation": merged.get("limitation"),
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(
                f"inject discover inputs={payload['input_count']} "
                f"scenarios={payload['scenario_count']}"
            )
            for row in payload["inputs"][:20]:
                print(
                    f"  {row.get('method')} {row.get('path')} "
                    f"{row.get('location')}:{row.get('name')}"
                )
        return 0

    if args.cmd == "busl":
        from .business_logic.policy import load_business_policy

        if getattr(args, "busl_cmd", None) != "policy":
            print("usage: security-coach busl policy <json-path>", file=sys.stderr)
            return 2
        try:
            raw = json.loads(Path(args.path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"busl_error: {exc}", file=sys.stderr)
            return 1
        # Accept either wrapped auth_config or bare business_logic object
        if "business_logic" in raw or "busl_policy" in raw:
            policy = load_business_policy(raw)
        else:
            policy = load_business_policy({"business_logic": raw, "test_environment": True})
        if args.json:
            print(json.dumps(policy, indent=2))
        else:
            print(
                f"busl policy configured={policy.get('configured')} "
                f"fp={policy.get('fingerprint')} "
                f"writes={policy.get('allow_writes')} env={policy.get('test_environment')}"
            )
        return 0 if policy.get("configured") else 1

    if args.cmd == "browser":
        from .browser import run_browser_passive_assessment
        from .scope import private_targets_allowed

        cmd = getattr(args, "browser_cmd", None)
        if cmd not in ("discover", "inspect"):
            print("usage: security-coach browser {discover,inspect} <url>", file=sys.stderr)
            return 2
        try:
            with private_targets_allowed(True):
                assessment = run_browser_passive_assessment(
                    args.url,
                    prefer_playwright=bool(getattr(args, "prefer_playwright", False)),
                )
        except Exception as exc:  # noqa: BLE001
            print(f"browser_error: {exc}", file=sys.stderr)
            return 1
        surface = assessment.surface or {}
        payload = {
            "ok": bool(surface.get("ok")),
            "backend": assessment.backend,
            "fingerprint": assessment.fingerprint,
            "page_url": assessment.page_url,
            "counts": {
                "links": len(surface.get("links") or []),
                "forms": len(surface.get("forms") or []),
                "inputs": len(surface.get("inputs") or []),
                "inline_scripts": surface.get("inline_script_count"),
            },
            "script_analysis": surface.get("script_analysis"),
            "marker_probe": assessment.marker_probe if cmd == "inspect" else None,
            "limitations": assessment.limitations,
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(
                f"browser {cmd} backend={assessment.backend} ok={payload['ok']} "
                f"fp={assessment.fingerprint} links={payload['counts']['links']} "
                f"forms={payload['counts']['forms']}"
            )
        return 0 if payload["ok"] else 1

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

    if args.cmd == "remediate":
        from .remediation.service import remediation_service as _remsvc

        rcmd = getattr(args, "remediate_cmd", None)
        if rcmd == "list":
            result = _remsvc.list(args.assessment_id)
        elif rcmd == "inspect":
            result = _remsvc.inspect(args.assessment, args.remediation_id)
        elif rcmd == "generate":
            result = _remsvc.generate(
                args.assessment,
                args.finding_id,
                repo_path=getattr(args, "repo", None),
                allow_ai=bool(getattr(args, "allow_ai", False)),
                share_external=bool(getattr(args, "share_external", False)),
                ai_provider=getattr(args, "ai_provider", None),
            )
        elif rcmd == "history":
            result = _remsvc.history(args.assessment_id, limit=getattr(args, "limit", 50))
        elif rcmd == "verify-plan":
            result = _remsvc.verification_linkage(args.assessment, args.remediation_id)
        elif rcmd == "verify":
            result = _remsvc.remediation_verify(
                args.assessment,
                args.remediation_id,
                authorization_confirmed=bool(getattr(args, "authorization_confirmed", False)),
                allow_browser=getattr(args, "allow_browser", None),
                run_replay=not bool(getattr(args, "no_replay", False)),
                operator=getattr(args, "by", "cli"),
            )
        elif rcmd == "report":
            result = _remsvc.remediation_report(args.assessment, args.remediation_id)
        else:
            print(
                "usage: security-coach remediate list|inspect|generate|history|verify-plan|verify|report ...",
                file=sys.stderr,
            )
            return 2
        print(json.dumps(result, indent=2))
        return 0 if result.get("ok") else 1

    if args.cmd == "workspace":
        from .remediation.service import remediation_service as _remsvc

        wcmd = getattr(args, "workspace_cmd", None)
        if wcmd == "create":
            result = _remsvc.workspace_create(
                source_repo=args.repo,
                assessment_id=getattr(args, "assessment", None),
                patch_id=getattr(args, "patch", None),
                operator=getattr(args, "by", "cli"),
            )
        elif wcmd == "inspect":
            result = _remsvc.workspace_inspect(args.workspace_id)
        elif wcmd == "list":
            result = _remsvc.workspace_list(limit=getattr(args, "limit", 50))
        elif wcmd == "cleanup":
            result = _remsvc.workspace_cleanup(
                args.workspace_id,
                confirm_cleanup=bool(getattr(args, "confirm_cleanup", False)),
                operator=getattr(args, "by", "cli"),
                assessment_id=getattr(args, "assessment", None),
            )
        else:
            print(
                "usage: security-coach workspace create|inspect|list|cleanup ...",
                file=sys.stderr,
            )
            return 2
        print(json.dumps(result, indent=2))
        return 0 if result.get("ok") else 1

    if args.cmd == "patch":
        from .remediation.service import remediation_service as _remsvc

        pcmd = getattr(args, "patch_cmd", None)
        if pcmd == "generate":
            result = _remsvc.generate_patch(
                args.assessment,
                args.remediation_id,
                repo_path=getattr(args, "repo", None),
                mode=getattr(args, "mode", None),
                allow_ai=bool(getattr(args, "allow_ai", False)),
                share_external=bool(getattr(args, "share_external", False)),
                ai_provider=getattr(args, "ai_provider", None),
            )
        elif pcmd == "inspect":
            result = _remsvc.inspect_patch(args.assessment, args.patch_id)
        elif pcmd == "preview":
            result = _remsvc.patch_preview(args.assessment, args.patch_id)
        elif pcmd == "validate":
            result = _remsvc.validate_patch(
                args.assessment,
                args.patch_id,
                repo_path=getattr(args, "repo", None),
                allow_run_tests=bool(getattr(args, "allow_run_tests", False)),
            )
        elif pcmd == "approve":
            result = _remsvc.decide(
                args.assessment,
                args.patch_id,
                approve=True,
                reviewer=getattr(args, "by", "cli"),
                notes=getattr(args, "notes", ""),
            )
        elif pcmd == "reject":
            result = _remsvc.decide(
                args.assessment,
                args.patch_id,
                approve=False,
                reviewer=getattr(args, "by", "cli"),
                notes=getattr(args, "notes", ""),
            )
        elif pcmd == "apply":
            result = _remsvc.patch_apply(
                args.assessment,
                args.patch_id,
                workspace_id=args.workspace,
                confirm_apply=bool(getattr(args, "confirm_apply", False)),
                operator=getattr(args, "by", "cli"),
            )
        elif pcmd == "validation-history":
            a_hist = _remsvc.history(args.assessment)
            vals = [
                v
                for v in (a_hist.get("validations") or [])
                if v.get("patch_id") == args.patch_id
            ]
            result = {"ok": True, "patch_id": args.patch_id, "validations": vals}
        else:
            print(
                "usage: security-coach patch generate|inspect|preview|validate|approve|reject|apply|validation-history ...",
                file=sys.stderr,
            )
            return 2
        print(json.dumps(result, indent=2))
        return 0 if result.get("ok") else 1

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

    if args.cmd == "beta":
        bcmd = getattr(args, "beta_cmd", None)
        if bcmd == "feedback":
            from .beta.feedback import record_feedback

            result = record_feedback(
                summary=args.summary,
                details=getattr(args, "details", "") or "",
                issue_class=getattr(args, "issue_class", None),
                assessment_id=getattr(args, "assessment", None),
                command=getattr(args, "command", None),
                operator=getattr(args, "by", "beta"),
                contact=getattr(args, "contact", "") or "",
            )
            print(json.dumps(result, indent=2))
            return 0 if result.get("ok") else 1
        if bcmd == "support-bundle":
            from .beta.support_bundle import build_support_bundle

            result = build_support_bundle(
                assessment_id=getattr(args, "assessment", None),
                note=getattr(args, "note", "") or "",
            )
            print(json.dumps(result, indent=2))
            return 0 if result.get("ok") else 1
        print("usage: security-coach beta {feedback,support-bundle} ...", file=sys.stderr)
        return 2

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
        from .auth_identities import merge_identity_config
        from .cli_support import map_assess_service_error, print_soft_attestation_notice
        from .services.assessment import service as _assess_svc
        from .store import assessment_from_dict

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
                tenant_object_url_template=getattr(args, "tenant_object_url_template", None),
                tenant_id_a=getattr(args, "tenant_id_a", None),
                tenant_id_b=getattr(args, "tenant_id_b", None),
                authorized_test_accounts=bool(getattr(args, "confirm_test_accounts", False)),
            )
            if getattr(args, "openapi", None):
                auth_config["openapi_path"] = args.openapi
            if getattr(args, "allow_api_write_tests", False):
                auth_config["allow_api_write_tests"] = True
            if getattr(args, "allow_browser", False):
                auth_config["allow_browser"] = True
            if getattr(args, "prefer_playwright", False):
                auth_config["prefer_playwright"] = True
            credentials, roles, auth_config = merge_identity_config(
                identities_json=getattr(args, "identities_json", None),
                roles=roles,
                auth_config=auth_config,
                credentials=credentials,
                confirm_test_accounts=bool(getattr(args, "confirm_test_accounts", False)),
            )
            result = _assess_svc.assess_url(
                args.url,
                authorized_by=args.by,
                repo_path=args.repo,
                allow_private=args.allow_private,
                mode=args.mode,
                profile=getattr(args, "profile", "comprehensive") or "comprehensive",
                authorization_confirmed=getattr(args, "authorization_confirmed", None),
                attestation_surface="cli",
                allow_authenticated=args.allow_authenticated,
                credentials=credentials,
                auth_config=auth_config,
                roles=roles,
                api_base=args.api_base,
                allow_lockout_probe=args.allow_lockout_probe,
                allow_api_probes=getattr(args, "allow_api_probes", False)
                or bool(getattr(args, "openapi", None)),
                openapi_path=getattr(args, "openapi", None),
                allow_api_write_tests=bool(getattr(args, "allow_api_write_tests", False)),
                allow_browser=bool(getattr(args, "allow_browser", False)),
                prefer_playwright=bool(getattr(args, "prefer_playwright", False)),
                compact=False,
            )
        except FileNotFoundError as exc:
            print(f"config_not_found: {exc}", file=sys.stderr)
            return 2
        except Exception as exc:  # noqa: BLE001
            print(f"assess_failed: {exc}", file=sys.stderr)
            return 1
        print_soft_attestation_notice(result.get("attestation") if isinstance(result, dict) else None)
        if not result.get("ok"):
            err = str(result.get("error") or "assess_failed")
            detail = result.get("detail") or ""
            if err == "scope_denied":
                print(f"scope_denied: {detail}", file=sys.stderr)
                print(
                    "hint: only http(s) targets; cloud metadata IPs/hosts are always blocked",
                    file=sys.stderr,
                )
            else:
                print(f"{err}: {detail}".rstrip(": "), file=sys.stderr)
            return map_assess_service_error(result)
        data = result.get("assessment") or {}
        a = assessment_from_dict(data) if isinstance(data, dict) and data.get("id") else None
        if a is None:
            print("assess_failed: missing assessment payload", file=sys.stderr)
            return 1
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
                        authorization_confirmed=getattr(args, "authorization_confirmed", None),
                        attestation_surface="cli",
                    )
            except ScopeError as exc:
                print(f"scope_denied: {exc}", file=sys.stderr)
                return 2
            print(json.dumps(result, indent=2) if args.json else json.dumps(result, indent=2))
            return 0 if result.get("ok") or result.get("success") else 1
        if vcmd == "finding":
            result = _vsvc.verify_finding(
                args.assessment,
                args.finding_id,
                authorized_by=getattr(args, "by", "cli"),
                allow_private=getattr(args, "allow_private", True),
                authorization_confirmed=getattr(args, "authorization_confirmed", None),
                attestation_surface="cli",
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
            # Default accept when neither flag set (backward compatible).
            accept = True if not getattr(args, "reject", False) else False
            if getattr(args, "accept", False):
                accept = True
            result = _vcore.verify_manual(
                args.assessment,
                args.finding_id,
                accept=accept,
                reviewer=getattr(args, "by", "cli"),
                reason=getattr(args, "reason", ""),
                evidence=getattr(args, "evidence", ""),
            )
        elif vcmd == "scenarios":
            result = _vcore.list_scenarios(args.assessment_id)
        elif vcmd == "inspect":
            result = _vcore.inspect_scenario(args.assessment, args.scenario_id)
        elif vcmd == "replay":
            from .attestation import resolve_authorization_confirmed
            from .cli_support import print_soft_attestation_notice

            _conf, _att = resolve_authorization_confirmed(
                getattr(args, "authorization_confirmed", None),
                surface="cli",
                operation="scenario_replay",
            )
            print_soft_attestation_notice(_att)
            result = _vcore.replay_scenario(
                args.assessment,
                args.scenario_id,
                reviewer=getattr(args, "by", "cli"),
                allow_private=getattr(args, "allow_private", True),
                authorization_confirmed=_conf,
                allow_browser=getattr(args, "allow_browser", None),
                allow_api_probes=getattr(args, "allow_api_probes", None),
            )
        elif vcmd == "compare":
            result = _vcore.compare_scenario(args.assessment, args.scenario_id)
        elif vcmd == "scenario-history":
            result = _vcore.scenario_replay_history(
                args.assessment_id, limit=getattr(args, "limit", 50)
            )
        else:
            print(
                "usage: security-coach verify <assessment-id> | "
                "verify finding|plan|status|history|regressions|report|manual|"
                "scenarios|inspect|replay|compare|scenario-history ...",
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
