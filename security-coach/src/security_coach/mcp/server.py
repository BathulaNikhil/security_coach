"""FastMCP stdio server — thin protocol adapters over AssessmentService.

Do not put assessment/scoring logic here. Shared engines live under runner/static/services.
Logs must not go to stdout (stdio transport).
"""

from __future__ import annotations

import json
import os
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from ..attestation import attach_attestation, resolve_authorization_confirmed
from ..catalog import checklist_items, load_adapters, load_checklist, load_wstg, wstg_cases
from ..catalog_matrix import build_implementation_matrix
from ..probes.http import probe_url, score_http_basics
from ..scope import private_targets_allowed
from ..services.assessment import service
from ..services.responses import err
from ..stack import detect_stack
from ..tools_map import map_checklist_to_wstg, next_practice_item

# Stdio MCP: keep application logs off stdout (never contaminate protocol)
from security_coach.config import load_config
from security_coach.logging_setup import configure_logging
from security_coach.promptlib import (
    build_assessment_coach,
    build_cli_coach,
    build_coverage_coach,
    build_finding_coach,
    build_next_gap_coach,
    build_remediation_coach,
    build_report_coach,
    build_risk_coach,
    build_run_206_assessment,
    build_secured_journey_coach,
    build_verification_coach,
    harden_finding as prompt_harden_finding,
    next_gap as prompt_next_gap,
    server_instructions,
)

_cfg = load_config()
_log = configure_logging(_cfg.log_level, name="security_coach.mcp")

# Vercel / remote HTTP: SECURITY_COACH_MCP_HTTP=1 enables stateless JSON transport.
_http_mode = os.getenv("SECURITY_COACH_MCP_HTTP", "").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}


def _http_transport_security() -> TransportSecuritySettings | None:
    """Host allowlist for remote MCP. Empty allowlist + protection=on rejects all Hosts (421)."""
    if not _http_mode:
        return None
    raw = os.getenv("SECURITY_COACH_MCP_ALLOWED_HOSTS", "").strip()
    if raw:
        hosts = [h.strip() for h in raw.split(",") if h.strip()]
        origins = [
            o.strip()
            for o in os.getenv("SECURITY_COACH_MCP_ALLOWED_ORIGINS", "").split(",")
            if o.strip()
        ]
        return TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=hosts,
            allowed_origins=origins,
        )
    # Serverless (Vercel): deployment host varies; disable rebinding checks.
    return TransportSecuritySettings(enable_dns_rebinding_protection=False)


mcp = FastMCP(
    "security-coach",
    instructions=server_instructions(),
    stateless_http=_http_mode,
    json_response=_http_mode,
    transport_security=_http_transport_security(),
)

VERSION = "0.8.1"


def _lookup_procedure(catalog_ref: str) -> dict[str, Any] | None:
    ref = (catalog_ref or "").strip()
    matrix = build_implementation_matrix()
    if ref.lower().startswith("checklist.") or ref.isdigit():
        cid = int(ref.split(".", 1)[-1] if "." in ref else ref)
        for row in matrix["checklist_70"]["items"]:
            if int(row["catalog_id"]) == cid:
                return {
                    "ok": True,
                    "catalog_ref": f"checklist.{cid}",
                    "workflow": row["workflow"],
                    "automated_checks": row["automated_checks"],
                    "has_automation": row["has_automation"],
                    "procedure": row["procedure"],
                    "manual_check_id": f"manual.checklist.{cid}",
                }
        return None
    wid = ref.split(".", 1)[-1].upper() if ref.lower().startswith("wstg.") else ref.upper()
    if wid.startswith("WSTG-"):
        for row in matrix["wstg_136"]["items"]:
            if str(row["catalog_id"]).upper() == wid:
                return {
                    "ok": True,
                    "catalog_ref": f"wstg.{row['catalog_id']}",
                    "workflow": row["workflow"],
                    "automated_checks": row["automated_checks"],
                    "has_automation": row["has_automation"],
                    "procedure": row["procedure"],
                    "manual_check_id": f"manual.wstg.{row['catalog_id']}",
                }
    return None


# ---------------------------------------------------------------------------
# Phase 4 canonical tool names (security_coach_*)
# ---------------------------------------------------------------------------


@mcp.tool()
def security_coach_assess_url(
    target_url: str,
    profile: str = "comprehensive",
    authorization_confirmed: bool | None = None,
    allow_api_probes: bool = False,
    api_base: str | None = None,
    allow_private: bool = True,
    mode: str = "full",
    authorized_by: str = "mcp",
    allow_authenticated: bool = False,
    allow_lockout_probe: bool = False,
    confirm_test_accounts: bool = False,
    credentials: dict[str, Any] | None = None,
    auth_config: dict[str, Any] | None = None,
    roles: dict[str, Any] | None = None,
    compact: bool = True,
) -> dict[str, Any]:
    """Dynamic URL assessment via shared engine.

    Requires authorization_confirmed=true. Omitting the flag does **not** grant
    permission (unless SECURITY_COACH_LEGACY_SOFT_ATTESTATION=1).
    """
    cfg = dict(auth_config or {})
    if confirm_test_accounts:
        cfg["authorized_test_accounts"] = True
    return service.assess_url(
        target_url,
        authorized_by=authorized_by,
        profile=profile,
        authorization_confirmed=authorization_confirmed,
        attestation_surface="mcp",
        allow_private=allow_private,
        mode=mode,
        allow_api_probes=allow_api_probes,
        api_base=api_base,
        allow_authenticated=allow_authenticated,
        allow_lockout_probe=allow_lockout_probe,
        credentials=credentials,
        auth_config=cfg,
        roles=roles,
        compact=compact,
    )


@mcp.tool()
def security_coach_auth_prerequisites(
    allow_authenticated: bool = False,
    confirm_test_accounts: bool = False,
    credentials: dict[str, Any] | None = None,
    auth_config: dict[str, Any] | None = None,
    roles: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Non-secret readiness report for authenticated testing scenarios."""
    from security_coach.auth_identities import auth_prerequisites_report

    cfg = dict(auth_config or {})
    if confirm_test_accounts:
        cfg["authorized_test_accounts"] = True
    return {
        "ok": True,
        "report": auth_prerequisites_report(
            allow_authenticated=allow_authenticated,
            credentials=credentials,
            roles=roles,
            auth_config=cfg,
        ),
    }


@mcp.tool()
def security_coach_openapi_inventory(
    openapi_path: str,
    limit: int = 30,
) -> dict[str, Any]:
    """Validate OpenAPI 3.x and return a secret-free operation inventory (no external $ref fetch)."""
    from security_coach.openapi import OpenAPIParseError, build_operation_inventory, load_openapi_document

    try:
        doc = load_openapi_document(openapi_path)
        inv = build_operation_inventory(doc)
    except OpenAPIParseError as exc:
        return {"ok": False, "error": "openapi_parse_error", "detail": str(exc)}
    except OSError as exc:
        return {"ok": False, "error": "openapi_io_error", "detail": str(exc)}
    ops = (inv.get("operations") or [])[: max(1, int(limit))]
    return {
        "ok": True,
        "fingerprint": inv.get("fingerprint"),
        "openapi_version": inv.get("openapi_version"),
        "title": inv.get("title"),
        "operation_count": inv.get("operation_count"),
        "counts": inv.get("counts"),
        "security_schemes": inv.get("security_schemes"),
        "unsupported": inv.get("unsupported"),
        "operations": ops,
        "limitation": inv.get("limitation"),
    }


@mcp.tool()
def security_coach_discover_inputs(
    openapi_path: str = "",
    limit: int = 50,
) -> dict[str, Any]:
    """Discover candidate API inputs from an OpenAPI document (no live requests, no secrets)."""
    from security_coach.injection.discovery import merge_discovered_inputs
    from security_coach.injection.scenarios import build_injection_scenarios
    from security_coach.openapi import OpenAPIParseError, build_operation_inventory, load_openapi_document

    if not openapi_path:
        return {"ok": False, "error": "openapi_path_required"}
    try:
        doc = load_openapi_document(openapi_path)
        inv = build_operation_inventory(doc)
    except OpenAPIParseError as exc:
        return {"ok": False, "error": "openapi_parse_error", "detail": str(exc)}
    except OSError as exc:
        return {"ok": False, "error": "openapi_io_error", "detail": str(exc)}
    merged = merge_discovered_inputs(inv, None)
    scenarios = build_injection_scenarios(merged.get("inputs") or [], limit=12)
    inputs = (merged.get("inputs") or [])[: max(1, int(limit))]
    return {
        "ok": True,
        "input_count": merged.get("input_count"),
        "sources": merged.get("sources"),
        "inputs": inputs,
        "scenario_count": len(scenarios),
        "scenario_fingerprints": [s.get("fingerprint") for s in scenarios],
        "limitation": merged.get("limitation"),
    }


@mcp.tool()
def security_coach_browser_inspect(
    url: str,
    prefer_playwright: bool = False,
    authorization_confirmed: bool | None = None,
    allow_private: bool = False,
) -> dict[str, Any]:
    """Passive client-side discovery + inert marker summary (no credentials; scope-enforced).

    Requires authorization_confirmed=true. Omitting does not grant permission
    (unless SECURITY_COACH_LEGACY_SOFT_ATTESTATION=1). Default allow_private=false.
    """
    from security_coach.browser import run_browser_passive_assessment
    from security_coach.scope import ScopeError, private_targets_allowed

    confirmed, attestation = resolve_authorization_confirmed(
        authorization_confirmed, surface="mcp", operation="browser_inspect"
    )
    if not confirmed:
        return attach_attestation(
            err(
                "authorization_required",
                attestation.get("detail")
                or "Set authorization_confirmed=true to inspect a target you are authorized to test",
            ),
            attestation,
        )
    if not url:
        return attach_attestation({"ok": False, "error": "url_required"}, attestation)
    try:
        with private_targets_allowed(bool(allow_private)):
            assessment = run_browser_passive_assessment(
                url, prefer_playwright=prefer_playwright
            )
    except ScopeError as exc:
        return attach_attestation(
            {"ok": False, "error": "scope_denied", "detail": str(exc)}, attestation
        )
    except Exception as exc:  # noqa: BLE001
        return attach_attestation(
            {"ok": False, "error": "browser_error", "detail": str(exc)[:200]},
            attestation,
        )
    surface = assessment.surface or {}
    return attach_attestation({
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
        "flows": ((surface.get("script_analysis") or {}).get("flows") or [])[:10],
        "marker_contexts": ((assessment.marker_probe or {}).get("context") or {}).get("contexts"),
        "limitations": assessment.limitations,
    }, attestation)


@mcp.tool()
def security_coach_assess_repo(
    repository_path: str,
    profile: str = "comprehensive",
    mode: str = "full",
    authorized_by: str = "mcp",
    compact: bool = True,
) -> dict[str, Any]:
    """Static repository assessment (never executes repo code)."""
    return service.assess_repo(
        repository_path,
        authorized_by=authorized_by,
        profile=profile,
        mode=mode,
        compact=compact,
    )


@mcp.tool()
def security_coach_assess_project(
    repository_path: str | None = None,
    target_url: str | None = None,
    profile: str = "comprehensive",
    authorization_confirmed: bool | None = None,
    allow_api_probes: bool = False,
    api_base: str | None = None,
    allow_private: bool = True,
    mode: str = "full",
    authorized_by: str = "mcp",
    compact: bool = True,
) -> dict[str, Any]:
    """Combined static + dynamic assessment. URL path requires authorization_confirmed=true."""
    return service.assess_project(
        repository_path=repository_path,
        target_url=target_url,
        authorized_by=authorized_by,
        profile=profile,
        authorization_confirmed=authorization_confirmed,
        attestation_surface="mcp",
        allow_private=allow_private,
        allow_api_probes=allow_api_probes,
        api_base=api_base,
        mode=mode,
        compact=compact,
    )


@mcp.tool()
def security_coach_get_status(assessment_id: str) -> dict[str, Any]:
    """Assessment status / Secured badge."""
    return service.get_status(assessment_id)


@mcp.tool()
def security_coach_get_findings(
    assessment_id: str,
    status: str | None = None,
    offset: int = 0,
    limit: int = 50,
) -> dict[str, Any]:
    """Paginated findings (compact, redacted)."""
    return service.get_findings(assessment_id, status=status, offset=offset, limit=limit)


@mcp.tool()
def security_coach_get_finding(assessment_id: str, check_id: str) -> dict[str, Any]:
    """Single finding by check_id."""
    return service.get_finding(assessment_id, check_id)


@mcp.tool()
def security_coach_explain_finding(assessment_id: str, check_id: str) -> dict[str, Any]:
    """Attack-path explanation + remediation pointer."""
    return service.explain_finding(assessment_id, check_id)


@mcp.tool()
def security_coach_get_evidence(
    assessment_id: str,
    check_id: str | None = None,
) -> dict[str, Any]:
    """Evidence blobs (secrets redacted)."""
    return service.get_evidence(assessment_id, check_id)


@mcp.tool()
def security_coach_get_remediation(ref: str) -> dict[str, Any]:
    """Remediation / fix guidance for check_id or catalog ref."""
    return service.get_remediation(ref)


@mcp.tool()
def security_coach_get_fix_queue(assessment_id: str, limit: int = 40) -> dict[str, Any]:
    """Prioritized open items with how_to_fix."""
    return service.get_fix_queue(assessment_id, limit=limit)


@mcp.tool()
def security_coach_get_verification_steps(ref: str) -> dict[str, Any]:
    """How to verify a fix for a check/catalog ref."""
    return service.get_verification_steps(ref)


@mcp.tool()
def security_coach_compare_assessments(
    assessment_a: str,
    assessment_b: str,
) -> dict[str, Any]:
    """Compare two assessment runs (missing ≠ resolved)."""
    return service.compare(assessment_a, assessment_b)


@mcp.tool()
def security_coach_generate_report(assessment_id: str) -> dict[str, Any]:
    """Markdown report."""
    return service.generate_report(assessment_id)


@mcp.tool()
def security_coach_export_assessment(
    assessment_id: str,
    format: str = "json",
) -> dict[str, Any]:
    """Export assessment as json or markdown."""
    return service.export_assessment(assessment_id, format=format)


@mcp.tool()
def security_coach_get_catalog(which: str = "all") -> dict[str, Any]:
    """Catalog summary or checklist/wstg lists."""
    return service.get_catalog(which=which)


@mcp.tool()
def security_coach_get_control(catalog_ref: str) -> dict[str, Any]:
    """Single catalog control guidance (checklist.N / wstg.… )."""
    return service.get_control(catalog_ref)


@mcp.tool()
def security_coach_get_coverage(assessment_id: str | None = None) -> dict[str, Any]:
    """Implementation matrix or assessment coverage."""
    return service.get_coverage(assessment_id)


@mcp.tool()
def security_coach_validate_catalog() -> dict[str, Any]:
    """Validate 206 catalogs + check-map integrity."""
    return service.validate_catalog()


@mcp.tool()
def security_coach_get_pending_manual_checks(
    assessment_id: str,
    offset: int = 0,
    limit: int = 40,
) -> dict[str, Any]:
    """Pending manual catalog checks."""
    return service.pending_manual(assessment_id, offset=offset, limit=limit)


@mcp.tool()
def security_coach_submit_manual_result(
    assessment_id: str,
    check_id: str,
    status: str,
    evidence: str = "",
    notes: str = "",
    submitted_by: str = "mcp",
    compact: bool = True,
) -> dict[str, Any]:
    """Submit manual PASS/FAIL/N/A/BLOCKED with evidence; history preserved in meta."""
    return service.submit_manual(
        assessment_id,
        check_id,
        status,
        evidence=evidence,
        notes=notes,
        submitted_by=submitted_by,
        compact=compact,
    )


@mcp.tool()
def security_coach_server_info() -> dict[str, Any]:
    """MCP server version and transport info."""
    return {
        "success": True,
        "ok": True,
        "name": "security-coach",
        "version": VERSION,
        "transport": "stdio",
        "sdk": "mcp.server.fastmcp.FastMCP",
        "note": "Thin MCP layer over AssessmentService; engines are not duplicated.",
    }


# ---------------------------------------------------------------------------
# Phase 5 control intelligence tools (shared AssessmentService)
# ---------------------------------------------------------------------------


@mcp.tool()
def security_coach_get_control_coverage(assessment_id: str | None = None) -> dict[str, Any]:
    """Multi-axis coverage report (catalog/dynamic/static/manual/evidence/mapping)."""
    return service.get_control_coverage(assessment_id)


@mcp.tool()
def security_coach_get_control_evidence_policy(control_id: str) -> dict[str, Any]:
    """Evidence policy for one control (Pass/Fail/N/A rules + limitations)."""
    return service.get_control_evidence_policy(control_id)


@mcp.tool()
def security_coach_get_manual_procedure(control_id: str) -> dict[str, Any]:
    """Structured safe manual procedure for MANUAL/PARTIAL controls."""
    return service.get_manual_procedure(control_id)


@mcp.tool()
def security_coach_get_control_applicability(
    control_id: str,
    repository_path: str | None = None,
) -> dict[str, Any]:
    """Stack applicability decision: applicable | not_applicable | unknown | blocked."""
    return service.get_control_applicability(control_id, repository_path=repository_path)


@mcp.tool()
def security_coach_get_coverage_breakdown(by: str = "automation") -> dict[str, Any]:
    """Coverage grouped by category|stack|engine|source_catalog|automation|severity."""
    return service.get_coverage_breakdown(by=by)


# ---------------------------------------------------------------------------
# Phase 6 risk intelligence tools
# ---------------------------------------------------------------------------


@mcp.tool()
def security_coach_get_risk_overview(
    assessment_id: str,
    rebuild: bool = False,
) -> dict[str, Any]:
    """Risk intelligence overview (model version, summary, limits)."""
    return service.get_risk_overview(assessment_id, rebuild=rebuild)


@mcp.tool()
def security_coach_get_finding_risk(assessment_id: str, finding_id: str) -> dict[str, Any]:
    """Explainable per-finding risk score with dimensions A–D."""
    return service.get_finding_risk(assessment_id, finding_id)


@mcp.tool()
def security_coach_get_finding_confidence(assessment_id: str, finding_id: str) -> dict[str, Any]:
    """Finding confidence (HIGH/MEDIUM/LOW/INSUFFICIENT) — separate from severity."""
    return service.get_finding_confidence(assessment_id, finding_id)


@mcp.tool()
def security_coach_get_correlations(
    assessment_id: str,
    offset: int = 0,
    limit: int = 50,
    rebuild: bool = False,
) -> dict[str, Any]:
    """Evidence-based finding correlations."""
    return service.get_correlations(
        assessment_id, offset=offset, limit=limit, rebuild=rebuild
    )


@mcp.tool()
def security_coach_get_duplicate_groups(
    assessment_id: str,
    offset: int = 0,
    limit: int = 50,
    rebuild: bool = False,
) -> dict[str, Any]:
    """Duplicate candidate groups (originals preserved)."""
    return service.get_duplicate_groups(
        assessment_id, offset=offset, limit=limit, rebuild=rebuild
    )


@mcp.tool()
def security_coach_get_attack_paths(
    assessment_id: str,
    offset: int = 0,
    limit: int = 50,
    rebuild: bool = False,
) -> dict[str, Any]:
    """Defensive attack-path relationships (not exploit recipes)."""
    return service.get_attack_paths(
        assessment_id, offset=offset, limit=limit, rebuild=rebuild
    )


@mcp.tool()
def security_coach_get_remediation_priorities(
    assessment_id: str,
    offset: int = 0,
    limit: int = 50,
    rebuild: bool = False,
) -> dict[str, Any]:
    """Explainable remediation priority queue."""
    return service.get_remediation_priorities(
        assessment_id, offset=offset, limit=limit, rebuild=rebuild
    )


@mcp.tool()
def security_coach_explain_risk_score(assessment_id: str, finding_id: str) -> dict[str, Any]:
    """Full scoring rationale for one finding (risk-v1)."""
    return service.explain_risk_score(assessment_id, finding_id)


@mcp.tool()
def security_coach_compare_risk_snapshots(old_id: str, new_id: str) -> dict[str, Any]:
    """Compare risk snapshots; warns on scoring model mismatch."""
    return service.compare_risk_snapshots(old_id, new_id)


# ---------------------------------------------------------------------------
# Phase 7 continuous verification tools
# ---------------------------------------------------------------------------


@mcp.tool()
def security_coach_verify_assessment(
    assessment_id: str,
    authorization_confirmed: bool | None = None,
    allow_private: bool = True,
    authorized_by: str = "mcp",
    compact: bool = True,
) -> dict[str, Any]:
    """Verify open findings by reusing dynamic/static engines; evidence-aware decisions.

    Omitting authorization_confirmed does not grant permission (unless legacy soft-attestation env).
    """
    return service.verify(
        assessment_id,
        authorized_by=authorized_by,
        allow_private=allow_private,
        authorization_confirmed=authorization_confirmed,
        attestation_surface="mcp",
        compact=compact,
    )


@mcp.tool()
def security_coach_verify_finding(
    assessment_id: str,
    finding_id: str,
    authorization_confirmed: bool | None = None,
    allow_private: bool = True,
    authorized_by: str = "mcp",
) -> dict[str, Any]:
    """Verify a single finding via shared VerificationService."""
    return service.verify_finding(
        assessment_id,
        finding_id,
        authorized_by=authorized_by,
        authorization_confirmed=authorization_confirmed,
        attestation_surface="mcp",
        allow_private=allow_private,
    )


@mcp.tool()
def security_coach_get_verification_plan(assessment_id: str, finding_id: str) -> dict[str, Any]:
    """Verification plan (method, engine, evidence requirements, limitations)."""
    return service.get_verification_plan(assessment_id, finding_id)


@mcp.tool()
def security_coach_get_verification_status(
    verification_id: str,
    assessment_id: str | None = None,
) -> dict[str, Any]:
    """Status for a verification run id."""
    return service.get_verification_status(verification_id, assessment_id=assessment_id)


@mcp.tool()
def security_coach_get_verification_history(assessment_id: str, finding_id: str) -> dict[str, Any]:
    """Historical verification decisions for one finding."""
    return service.get_verification_history(assessment_id, finding_id)


@mcp.tool()
def security_coach_get_regressions(
    assessment_id: str,
    against_id: str | None = None,
) -> dict[str, Any]:
    """Regression detection vs prior assessment or verification history."""
    return service.get_regressions(assessment_id, against_id=against_id)


@mcp.tool()
def security_coach_get_verification_report(
    verification_id: str,
    assessment_id: str | None = None,
) -> dict[str, Any]:
    """Structured verification report (redacted)."""
    return service.get_verification_report(verification_id, assessment_id=assessment_id)


# ---------------------------------------------------------------------------
# Phase 18 scenario verification replay
# ---------------------------------------------------------------------------


@mcp.tool()
def security_coach_list_scenarios(assessment_id: str) -> dict[str, Any]:
    """List Phase 16/17 scenarios extractable from an assessment (no secrets)."""
    from security_coach.verification.service import verification_service

    return verification_service.list_scenarios(assessment_id)


@mcp.tool()
def security_coach_inspect_scenario(assessment_id: str, scenario_id: str) -> dict[str, Any]:
    """Inspect scenario metadata and replay eligibility."""
    from security_coach.verification.service import verification_service

    return verification_service.inspect_scenario(assessment_id, scenario_id)


@mcp.tool()
def security_coach_replay_scenario(
    assessment_id: str,
    scenario_id: str,
    authorization_confirmed: bool = False,
    allow_private: bool = True,
    authorized_by: str = "mcp",
    allow_browser: bool | None = None,
    allow_api_probes: bool | None = None,
) -> dict[str, Any]:
    """Replay one authorized scenario via shared engines; compare evidence.

    Requires authorization_confirmed=true (defaults false — matches remediation verify
    and VerificationService.replay_scenario).
    """
    from security_coach.verification.service import verification_service

    return verification_service.replay_scenario(
        assessment_id,
        scenario_id,
        reviewer=authorized_by,
        allow_private=allow_private,
        authorization_confirmed=authorization_confirmed,
        allow_browser=allow_browser,
        allow_api_probes=allow_api_probes,
    )


@mcp.tool()
def security_coach_compare_scenario(assessment_id: str, scenario_id: str) -> dict[str, Any]:
    """Compare original scenario evidence with latest replay."""
    from security_coach.verification.service import verification_service

    return verification_service.compare_scenario(assessment_id, scenario_id)


@mcp.tool()
def security_coach_scenario_replay_history(
    assessment_id: str,
    limit: int = 50,
) -> dict[str, Any]:
    """Auditable scenario replay history for an assessment."""
    from security_coach.verification.service import verification_service

    return verification_service.scenario_replay_history(assessment_id, limit=limit)


# ---------------------------------------------------------------------------
# Phase 19 remediation / patch proposals (never mutates worktree)
# ---------------------------------------------------------------------------


@mcp.tool()
def security_coach_list_remediations(assessment_id: str) -> dict[str, Any]:
    """List remediation records for an assessment."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.list(assessment_id)


@mcp.tool()
def security_coach_inspect_remediation(assessment_id: str, remediation_id: str) -> dict[str, Any]:
    """Inspect remediation + related patch proposals."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.inspect(assessment_id, remediation_id)


@mcp.tool()
def security_coach_generate_remediation(
    assessment_id: str,
    finding_id: str,
    repo_path: str | None = None,
    allow_ai: bool = False,
    share_external: bool = False,
    ai_provider: str | None = None,
) -> dict[str, Any]:
    """Generate evidence-driven remediation guidance (proposal only)."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.generate(
        assessment_id,
        finding_id,
        repo_path=repo_path,
        allow_ai=allow_ai,
        share_external=share_external,
        ai_provider=ai_provider,
    )


@mcp.tool()
def security_coach_generate_patch(
    assessment_id: str,
    remediation_id: str,
    repo_path: str | None = None,
    mode: str | None = None,
    allow_ai: bool = False,
    share_external: bool = False,
    ai_provider: str | None = None,
) -> dict[str, Any]:
    """Generate a patch proposal artifact — does not modify the repository."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.generate_patch(
        assessment_id,
        remediation_id,
        repo_path=repo_path,
        mode=mode,
        allow_ai=allow_ai,
        share_external=share_external,
        ai_provider=ai_provider,
    )


@mcp.tool()
def security_coach_inspect_patch(assessment_id: str, patch_id: str) -> dict[str, Any]:
    """Inspect a patch proposal and prior validations."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.inspect_patch(assessment_id, patch_id)


@mcp.tool()
def security_coach_validate_patch(
    assessment_id: str,
    patch_id: str,
    repo_path: str | None = None,
    allow_run_tests: bool = False,
) -> dict[str, Any]:
    """Validate patch proposal statically. Never marks findings FIXED."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.validate_patch(
        assessment_id,
        patch_id,
        repo_path=repo_path,
        allow_run_tests=allow_run_tests,
    )


@mcp.tool()
def security_coach_decide_patch(
    assessment_id: str,
    patch_id: str,
    approve: bool = False,
    reviewer: str = "mcp",
    notes: str = "",
) -> dict[str, Any]:
    """Record approval/rejection — does not apply patch or verify fix.

    Defaults to reject (approve=False). Pass approve=true explicitly to approve.
    """
    from security_coach.remediation.service import remediation_service

    return remediation_service.decide(
        assessment_id,
        patch_id,
        approve=approve,
        reviewer=reviewer,
        notes=notes,
    )


@mcp.tool()
def security_coach_remediation_history(assessment_id: str, limit: int = 50) -> dict[str, Any]:
    """Remediation, patch, validation, and decision history."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.history(assessment_id, limit=limit)


@mcp.tool()
def security_coach_remediation_verify_plan(
    assessment_id: str,
    remediation_id: str,
) -> dict[str, Any]:
    """Phase 18 verification linkage for a remediation (no FIXED claim)."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.verification_linkage(assessment_id, remediation_id)


# ---------------------------------------------------------------------------
# Phase 20 isolated workspace apply / verification
# ---------------------------------------------------------------------------


@mcp.tool()
def security_coach_workspace_create(
    source_repo: str,
    assessment_id: str | None = None,
    patch_id: str | None = None,
    operator: str = "mcp",
) -> dict[str, Any]:
    """Create an isolated directory copy for patch application (not an OS sandbox)."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.workspace_create(
        source_repo=source_repo,
        assessment_id=assessment_id,
        patch_id=patch_id,
        operator=operator,
    )


@mcp.tool()
def security_coach_workspace_inspect(workspace_id: str) -> dict[str, Any]:
    """Inspect an isolated workspace manifest and status."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.workspace_inspect(workspace_id)


@mcp.tool()
def security_coach_workspace_list(limit: int = 50) -> dict[str, Any]:
    """List isolated workspaces."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.workspace_list(limit=limit)


@mcp.tool()
def security_coach_workspace_cleanup(
    workspace_id: str,
    confirm_cleanup: bool = False,
    operator: str = "mcp",
    assessment_id: str | None = None,
) -> dict[str, Any]:
    """Delete an isolated workspace. Requires confirm_cleanup. Never touches original repo."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.workspace_cleanup(
        workspace_id,
        confirm_cleanup=confirm_cleanup,
        operator=operator,
        assessment_id=assessment_id,
    )


@mcp.tool()
def security_coach_patch_preview(assessment_id: str, patch_id: str) -> dict[str, Any]:
    """Preview a patch proposal without applying."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.patch_preview(assessment_id, patch_id)


@mcp.tool()
def security_coach_patch_apply(
    assessment_id: str,
    patch_id: str,
    workspace_id: str,
    confirm_apply: bool = False,
    operator: str = "mcp",
) -> dict[str, Any]:
    """Apply an APPROVED patch inside an isolated workspace only. Requires confirm_apply."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.patch_apply(
        assessment_id,
        patch_id,
        workspace_id=workspace_id,
        confirm_apply=confirm_apply,
        operator=operator,
    )


@mcp.tool()
def security_coach_remediation_verify(
    assessment_id: str,
    remediation_id: str,
    authorization_confirmed: bool = False,
    allow_browser: bool | None = None,
    run_replay: bool = True,
    operator: str = "mcp",
) -> dict[str, Any]:
    """Isolated-apply status + optional Phase 18 replay (never claims live FIXED alone)."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.remediation_verify(
        assessment_id,
        remediation_id,
        authorization_confirmed=authorization_confirmed,
        allow_browser=allow_browser,
        run_replay=run_replay,
        operator=operator,
    )


@mcp.tool()
def security_coach_remediation_report(assessment_id: str, remediation_id: str) -> dict[str, Any]:
    """Structured remediation lifecycle report with honest status distinctions."""
    from security_coach.remediation.service import remediation_service

    return remediation_service.remediation_report(assessment_id, remediation_id)


# ---------------------------------------------------------------------------
# Legacy tool names (aliases) — preserve existing clients
# ---------------------------------------------------------------------------


@mcp.tool()
def catalog_stats_tool() -> dict[str, Any]:
    """Confirm both catalogs are loaded: 70 + 136 = 206."""
    c70 = checklist_items()
    w136 = wstg_cases()
    matrix = build_implementation_matrix()
    return {
        "ok": True,
        "success": True,
        "checklist_70": len(c70),
        "wstg_136": len(w136),
        "total_206": len(c70) + len(w136),
        "with_automation": {
            "checklist": matrix["checklist_70"]["with_automation"],
            "wstg": matrix["wstg_136"]["with_automation"],
        },
        "manual_only": {
            "checklist": matrix["checklist_70"]["manual_only"],
            "wstg": matrix["wstg_136"]["manual_only"],
        },
    }


@mcp.tool()
def list_checklist(week: int | None = None) -> dict[str, Any]:
    items = checklist_items()
    if week is not None:
        items = [i for i in items if i.get("week") == week]
    return {"ok": True, "success": True, "count": len(items), "week": week, "items": items}


@mcp.tool()
def list_wstg(category: str | None = None) -> dict[str, Any]:
    cases = wstg_cases()
    if category:
        cat = category.strip().upper()
        cases = [
            c
            for c in cases
            if str(c.get("category", "")).upper() == cat
            or str(c.get("id", "")).upper().startswith(f"WSTG-{cat}")
        ]
    return {"ok": True, "success": True, "count": len(cases), "category": category, "cases": cases}


@mcp.tool()
def get_procedure_tool(catalog_ref: str) -> dict[str, Any]:
    try:
        found = _lookup_procedure(catalog_ref)
    except (TypeError, ValueError) as exc:
        return {"ok": False, "success": False, "error": "invalid_ref", "detail": str(exc)}
    if not found:
        return {"ok": False, "success": False, "error": "not_found", "detail": catalog_ref}
    return found


@mcp.tool()
def get_fix_guidance_tool(catalog_ref: str) -> dict[str, Any]:
    return service.get_remediation(catalog_ref)


@mcp.tool()
def fix_queue_tool(assessment_id: str, limit: int = 40) -> dict[str, Any]:
    return service.get_fix_queue(assessment_id, limit=limit)


@mcp.tool()
def secured_status_tool(assessment_id: str) -> dict[str, Any]:
    return service.get_status(assessment_id)


@mcp.tool()
def coverage_matrix_tool(include_procedures: bool = False) -> dict[str, Any]:
    matrix = json.loads(json.dumps(build_implementation_matrix()))
    if not include_procedures:
        for bucket in ("checklist_70", "wstg_136"):
            for row in matrix.get(bucket, {}).get("items") or []:
                if isinstance(row, dict) and "procedure" in row:
                    row["procedure"] = {"id": (row.get("procedure") or {}).get("id")}
    return {"ok": True, "success": True, "matrix": matrix}


@mcp.tool()
def assessment_coverage_tool(
    assessment_id: str,
    offset: int = 0,
    limit: int = 40,
    status: str | None = None,
) -> dict[str, Any]:
    cov = service.get_coverage(assessment_id)
    if not cov.get("ok"):
        return cov
    cm = cov.get("coverage") or {}
    rows = []
    for bucket, prefix in (("checklist_70", "checklist."), ("wstg_136", "wstg.")):
        for item in ((cm.get(bucket) or {}).get("items") or []):
            st = str(item.get("status") or "")
            if status and st.lower() != status.lower():
                continue
            rows.append(
                {
                    "ref": f"{prefix}{item.get('catalog_id')}",
                    "title": item.get("title"),
                    "status": st,
                }
            )
    offset = max(0, int(offset))
    limit = max(1, min(int(limit), 200))
    slice_ = rows[offset : offset + limit]
    return {
        "ok": True,
        "success": True,
        "assessment_id": assessment_id,
        "offset": offset,
        "returned": len(slice_),
        "total": len(rows),
        "items": slice_,
        "secured": cov.get("secured"),
    }


@mcp.tool()
def detect_stack_tool(repo_path: str) -> dict[str, Any]:
    try:
        return {"ok": True, "success": True, "stack": detect_stack(repo_path)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "success": False, "error": "stack_failed", "detail": str(exc)}


@mcp.tool()
def probe_url_tool(
    base_url: str,
    path: str = "/",
    allow_private: bool = False,
    authorization_confirmed: bool | None = None,
) -> dict[str, Any]:
    """Low-level HTTP probe. Requires authorization_confirmed=true (MCP deny-by-default)."""
    confirmed, attestation = resolve_authorization_confirmed(
        authorization_confirmed, surface="mcp", operation="probe_url"
    )
    if not confirmed:
        return attach_attestation(
            err(
                "authorization_required",
                attestation.get("detail")
                or "Set authorization_confirmed=true to probe a target you are authorized to test",
            ),
            attestation,
        )
    with private_targets_allowed(bool(allow_private)):
        return attach_attestation(
            {"ok": True, "success": True, "probe": probe_url(base_url, path)},
            attestation,
        )


@mcp.tool()
def score_http_basics_tool(
    base_url: str,
    allow_private: bool = False,
    authorization_confirmed: bool | None = None,
) -> dict[str, Any]:
    """Low-level HTTP scoring probe. Requires authorization_confirmed=true."""
    confirmed, attestation = resolve_authorization_confirmed(
        authorization_confirmed, surface="mcp", operation="score_http_basics"
    )
    if not confirmed:
        return attach_attestation(
            err(
                "authorization_required",
                attestation.get("detail")
                or "Set authorization_confirmed=true to score a target you are authorized to test",
            ),
            attestation,
        )
    with private_targets_allowed(bool(allow_private)):
        return attach_attestation(
            {"ok": True, "success": True, "score": score_http_basics(base_url)},
            attestation,
        )


@mcp.tool()
def next_practice_item_tool(completed_ids: list[int] | None = None) -> dict[str, Any]:
    return next_practice_item(completed_ids or [])


@mcp.tool()
def map_checklist_to_wstg_tool(checklist_id: int) -> dict[str, Any]:
    return map_checklist_to_wstg(checklist_id)


@mcp.tool()
def assess_url(
    target_url: str,
    authorized_by: str = "mcp",
    repo_path: str | None = None,
    allow_private: bool = True,
    mode: str = "full",
    profile: str = "comprehensive",
    authorization_confirmed: bool | None = None,
    allow_authenticated: bool = False,
    allow_api_probes: bool = False,
    allow_lockout_probe: bool = False,
    credentials: dict[str, Any] | None = None,
    auth_config: dict[str, Any] | None = None,
    roles: dict[str, Any] | None = None,
    api_base: str | None = None,
    compact: bool = True,
) -> dict[str, Any]:
    """Legacy alias → security_coach_assess_url."""
    return service.assess_url(
        target_url,
        authorized_by=authorized_by,
        profile=profile,
        authorization_confirmed=authorization_confirmed,
        attestation_surface="mcp",
        allow_private=allow_private,
        mode=mode,
        allow_api_probes=allow_api_probes,
        api_base=api_base,
        allow_authenticated=allow_authenticated,
        allow_lockout_probe=allow_lockout_probe,
        credentials=credentials,
        auth_config=auth_config,
        roles=roles,
        repo_path=repo_path,
        compact=compact,
    )


@mcp.tool()
def assess_repository(
    repo_path: str,
    authorized_by: str = "mcp",
    mode: str = "full",
    profile: str = "comprehensive",
    compact: bool = True,
) -> dict[str, Any]:
    """Legacy alias → security_coach_assess_repo."""
    return service.assess_repo(
        repo_path,
        authorized_by=authorized_by,
        profile=profile,
        mode=mode,
        compact=compact,
    )


@mcp.tool()
def assess_project(
    repo_path: str | None = None,
    target_url: str | None = None,
    authorized_by: str = "mcp",
    mode: str = "full",
    profile: str = "comprehensive",
    authorization_confirmed: bool | None = None,
    allow_private: bool = True,
    allow_api_probes: bool = False,
    api_base: str | None = None,
    compact: bool = True,
) -> dict[str, Any]:
    """Legacy alias → security_coach_assess_project."""
    return service.assess_project(
        repository_path=repo_path,
        target_url=target_url,
        authorized_by=authorized_by,
        profile=profile,
        authorization_confirmed=authorization_confirmed,
        attestation_surface="mcp",
        allow_private=allow_private,
        allow_api_probes=allow_api_probes,
        api_base=api_base,
        mode=mode,
        compact=compact,
    )


@mcp.tool()
def get_attack_path(assessment_id: str, check_id: str) -> dict[str, Any]:
    return service.explain_finding(assessment_id, check_id)


@mcp.tool()
def catalog_validate_tool() -> dict[str, Any]:
    return service.validate_catalog()


@mcp.tool()
def list_pending_manual_tool(
    assessment_id: str,
    offset: int = 0,
    limit: int = 40,
) -> dict[str, Any]:
    return service.pending_manual(assessment_id, offset=offset, limit=limit)


@mcp.tool()
def submit_manual_result_tool(
    assessment_id: str,
    check_id: str,
    status: str,
    evidence: str = "",
    notes: str = "",
    submitted_by: str = "mcp",
    compact: bool = True,
) -> dict[str, Any]:
    return service.submit_manual(
        assessment_id,
        check_id,
        status,
        evidence=evidence,
        notes=notes,
        submitted_by=submitted_by,
        compact=compact,
    )


@mcp.tool()
def compare_assessments_tool(assessment_a: str, assessment_b: str) -> dict[str, Any]:
    return service.compare(assessment_a, assessment_b)


@mcp.tool()
def get_assessment_tool(assessment_id: str, compact: bool = True) -> dict[str, Any]:
    st = service.get_status(assessment_id)
    if not st.get("ok"):
        return st
    # Include compact assessment via findings summary already in status;
    # for full payload use export
    if compact:
        return st
    return service.export_assessment(assessment_id, format="json")


@mcp.tool()
def report_markdown_tool(assessment_id: str) -> dict[str, Any]:
    return service.generate_report(assessment_id)


@mcp.tool()
def verify_assessment_tool(
    assessment_id: str,
    authorized_by: str = "mcp",
    allow_private: bool = True,
    compact: bool = True,
) -> dict[str, Any]:
    return service.verify(
        assessment_id,
        authorized_by=authorized_by,
        allow_private=allow_private,
        compact=compact,
    )


@mcp.tool()
def list_assessments_tool(limit: int = 50) -> dict[str, Any]:
    return service.list_recent(limit=limit)


@mcp.resource("coach://checklist/70")
def resource_checklist() -> str:
    return json.dumps(load_checklist(), indent=2)


@mcp.resource("coach://wstg/136")
def resource_wstg() -> str:
    return json.dumps(load_wstg(), indent=2)


@mcp.resource("coach://adapters/stacks")
def resource_adapters() -> str:
    return json.dumps(load_adapters(), indent=2)


@mcp.resource("coach://coverage/matrix")
def resource_coverage_matrix() -> str:
    return json.dumps(build_implementation_matrix(), indent=2)


@mcp.resource("coach://catalog/stats")
def resource_catalog_stats() -> str:
    c70 = checklist_items()
    w136 = wstg_cases()
    return json.dumps(
        {"checklist_70": len(c70), "wstg_136": len(w136), "total_206": len(c70) + len(w136)},
        indent=2,
    )


@mcp.prompt()
def harden_finding(finding_id: str, stack: str) -> str:
    """Legacy alias — Finding Coach with required finding_id + stack."""
    return prompt_harden_finding(finding_id, stack)


@mcp.prompt()
def next_gap(target_url: str, stack: str) -> str:
    """Legacy alias — Next Gap Coach for a URL target."""
    return prompt_next_gap(target_url, stack)


@mcp.prompt()
def run_206_assessment(target_url: str) -> str:
    return build_run_206_assessment(target_url)


@mcp.prompt()
def finding_coach(
    assessment_id: str = "",
    finding_id: str = "",
    stack: str = "",
) -> str:
    return build_finding_coach(
        assessment_id=assessment_id or None,
        finding_id=finding_id or None,
        check_id=finding_id or None,
        stack=stack or None,
    )


@mcp.prompt()
def next_gap_coach(
    assessment_id: str = "",
    target_url: str = "",
    stack: str = "",
) -> str:
    return build_next_gap_coach(
        assessment_id=assessment_id or None,
        target_url=target_url or None,
        stack=stack or None,
    )


@mcp.prompt()
def remediation_coach(
    assessment_id: str = "",
    finding_id: str = "",
    stack: str = "",
) -> str:
    return build_remediation_coach(
        assessment_id=assessment_id or None,
        finding_id=finding_id or None,
        check_id=finding_id or None,
        stack=stack or None,
    )


@mcp.prompt()
def assessment_coach(assessment_id: str = "", stack: str = "") -> str:
    return build_assessment_coach(assessment_id=assessment_id or None, stack=stack or None)


@mcp.prompt()
def verification_coach(
    assessment_id: str = "",
    finding_id: str = "",
    verification_id: str = "",
) -> str:
    return build_verification_coach(
        assessment_id=assessment_id or None,
        finding_id=finding_id or None,
        verification_id=verification_id or None,
    )


@mcp.prompt()
def risk_coach(assessment_id: str = "", finding_id: str = "") -> str:
    return build_risk_coach(
        assessment_id=assessment_id or None,
        finding_id=finding_id or None,
    )


@mcp.prompt()
def coverage_coach(assessment_id: str = "") -> str:
    return build_coverage_coach(assessment_id=assessment_id or None)


@mcp.prompt()
def report_coach(assessment_id: str = "", report_style: str = "technical") -> str:
    return build_report_coach(
        assessment_id=assessment_id or None,
        report_style=report_style or "technical",
    )


@mcp.prompt()
def secured_journey(assessment_id: str = "", stack: str = "") -> str:
    return build_secured_journey_coach(
        assessment_id=assessment_id or None,
        stack=stack or None,
    )


@mcp.prompt()
def cli_coach(assessment_id: str = "") -> str:
    return build_cli_coach(assessment_id=assessment_id or None)


def list_phase4_tool_names() -> list[str]:
    """Canonical Phase 4 tool names (for tests/docs)."""
    return [
        "security_coach_assess_url",
        "security_coach_assess_repo",
        "security_coach_assess_project",
        "security_coach_get_status",
        "security_coach_get_findings",
        "security_coach_get_finding",
        "security_coach_explain_finding",
        "security_coach_get_evidence",
        "security_coach_get_remediation",
        "security_coach_get_fix_queue",
        "security_coach_get_verification_steps",
        "security_coach_compare_assessments",
        "security_coach_generate_report",
        "security_coach_export_assessment",
        "security_coach_get_catalog",
        "security_coach_get_control",
        "security_coach_get_coverage",
        "security_coach_validate_catalog",
        "security_coach_get_pending_manual_checks",
        "security_coach_submit_manual_result",
        "security_coach_auth_prerequisites",
        "security_coach_openapi_inventory",
        "security_coach_discover_inputs",
        "security_coach_browser_inspect",
        "security_coach_server_info",
    ]


def list_phase5_tool_names() -> list[str]:
    """Phase 5 additions (control intelligence / coverage)."""
    return [
        "security_coach_get_control_coverage",
        "security_coach_get_control_evidence_policy",
        "security_coach_get_manual_procedure",
        "security_coach_get_control_applicability",
        "security_coach_get_coverage_breakdown",
    ]


def list_phase6_tool_names() -> list[str]:
    """Phase 6 risk intelligence tools."""
    return [
        "security_coach_get_risk_overview",
        "security_coach_get_finding_risk",
        "security_coach_get_finding_confidence",
        "security_coach_get_correlations",
        "security_coach_get_duplicate_groups",
        "security_coach_get_attack_paths",
        "security_coach_get_remediation_priorities",
        "security_coach_explain_risk_score",
        "security_coach_compare_risk_snapshots",
    ]


def list_phase7_tool_names() -> list[str]:
    """Phase 7 continuous verification tools."""
    return [
        "security_coach_verify_assessment",
        "security_coach_verify_finding",
        "security_coach_get_verification_plan",
        "security_coach_get_verification_status",
        "security_coach_get_verification_history",
        "security_coach_get_regressions",
        "security_coach_get_verification_report",
    ]


def list_phase18_tool_names() -> list[str]:
    """Phase 18 scenario replay tools (shared VerificationService)."""
    return [
        "security_coach_list_scenarios",
        "security_coach_inspect_scenario",
        "security_coach_replay_scenario",
        "security_coach_compare_scenario",
        "security_coach_scenario_replay_history",
    ]


def list_phase19_tool_names() -> list[str]:
    """Phase 19 remediation / patch proposal tools."""
    return [
        "security_coach_list_remediations",
        "security_coach_inspect_remediation",
        "security_coach_generate_remediation",
        "security_coach_generate_patch",
        "security_coach_inspect_patch",
        "security_coach_validate_patch",
        "security_coach_decide_patch",
        "security_coach_remediation_history",
        "security_coach_remediation_verify_plan",
    ]


def list_phase20_tool_names() -> list[str]:
    """Phase 20 workspace / isolated apply / verification tools."""
    return [
        "security_coach_workspace_create",
        "security_coach_workspace_inspect",
        "security_coach_workspace_list",
        "security_coach_workspace_cleanup",
        "security_coach_patch_preview",
        "security_coach_patch_apply",
        "security_coach_remediation_verify",
        "security_coach_remediation_report",
    ]


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
