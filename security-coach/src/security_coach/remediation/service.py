"""Phase 19 remediation service — shared by CLI and MCP; never mutates worktrees."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from security_coach.models import Assessment, Finding
from security_coach.remediation.ai.context import build_remediation_context
from security_coach.remediation.ai.provider import get_provider
from security_coach.remediation.apply import apply_patch_in_workspace, content_fingerprint, preview_patch
from security_coach.remediation.patch.generate import generate_patch_proposal
from security_coach.remediation.patch.levels import validate_levels
from security_coach.remediation.rca import analyze_root_cause
from security_coach.remediation.states import (
    AI_ASSISTED,
    ANALYZING,
    APPROVED,
    IDENTIFIED,
    MANUAL_GUIDANCE,
    PATCH_GENERATED,
    RECOMMENDATION_READY,
    REJECTED,
    REQUIRES_REVIEW,
    SUPERSEDED,
    VAL_L1_STRUCTURAL,
    VAL_L5_SECURITY_REPLAY,
    VALIDATION_FAILED,
    VALIDATION_PASSED,
    VALIDATION_PENDING,
)
from security_coach.remediation.verify_isolation import (
    attempt_scenario_replay_for_remediation,
    build_isolated_verification_report,
)
from security_coach.remediation.workspace import (
    cleanup_workspace,
    create_workspace,
    list_workspaces,
    load_workspace,
)
from security_coach.store import get_assessment, save_assessment


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _find_finding(a: Assessment, finding_id: str) -> Finding | None:
    for f in a.findings:
        if f.check_id == finding_id:
            return f
    return None


def _meta_list(a: Assessment, key: str) -> list[dict[str, Any]]:
    raw = (a.meta or {}).get(key) or []
    return [x for x in raw if isinstance(x, dict)]


def _save_meta_list(a: Assessment, key: str, rows: list[dict[str, Any]]) -> None:
    meta = dict(a.meta or {})
    meta[key] = rows[-200:]
    a.meta = meta
    save_assessment(a)


def list_remediations(assessment_id: str) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found", "detail": assessment_id}
    rows = _meta_list(a, "remediation_records")
    return {
        "ok": True,
        "assessment_id": assessment_id,
        "count": len(rows),
        "remediations": rows,
    }


def inspect_remediation(assessment_id: str, remediation_id: str) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found", "detail": assessment_id}
    for r in _meta_list(a, "remediation_records"):
        if r.get("remediation_id") == remediation_id or r.get("finding_id") == remediation_id:
            patches = [
                p
                for p in _meta_list(a, "patch_proposals")
                if p.get("remediation_id") == r.get("remediation_id")
            ]
            return {"ok": True, "remediation": r, "patches": patches}
    return {"ok": False, "error": "remediation_not_found", "detail": remediation_id}


def generate_remediation(
    assessment_id: str,
    finding_id: str,
    *,
    repo_path: str | None = None,
    allow_ai: bool = False,
    share_external: bool = False,
    ai_provider: str | None = None,
) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found", "detail": assessment_id}
    f = _find_finding(a, finding_id)
    if not f:
        return {"ok": False, "error": "finding_not_found", "detail": finding_id}

    rem_id = str(uuid4())
    record: dict[str, Any] = {
        "remediation_id": rem_id,
        "assessment_id": assessment_id,
        "finding_id": f.check_id,
        "check_id": f.check_id,
        "probe_id": f.check_id,
        "control_ids": [f"checklist.{i}" for i in (f.checklist_ids or [])]
        + list(f.wstg_ids or []),
        "severity": f.severity.value,
        "risk_score_contribution": None,
        "status": ANALYZING,
        "created_at": _now(),
        "updated_at": _now(),
        "stack": a.stack,
        "repo_path": repo_path,
    }

    rca = analyze_root_cause(a, f, repo_path=repo_path)
    record["root_cause_analysis"] = rca
    record["vulnerability_category"] = rca.get("family")
    record["evidence_references"] = rca.get("evidence_keys")
    record["affected_file"] = (rca.get("source") or {}).get("path")
    record["affected_source_range"] = {
        "line": (rca.get("source") or {}).get("line"),
        "attribution": (rca.get("source") or {}).get("attribution"),
    }
    record["affected_component"] = f.affected
    record["root_cause_explanation"] = rca.get("likely_root_cause")
    knowledge = rca.get("knowledge") or {}
    record["recommended_fix"] = knowledge.get("recommended_fix")
    record["alternative_fixes"] = knowledge.get("unsafe_alternatives") and [
        "See framework_guidance for safe options"
    ]
    record["framework_guidance"] = knowledge.get("framework_guidance")
    record["potential_compatibility_impact"] = "Unknown until patch scope is defined"
    record["security_impact"] = (knowledge.get("catalog") or {}).get("impact")
    record["implementation_complexity"] = (
        "low" if rca.get("can_generate_patch") else "medium_or_manual"
    )
    record["required_developer_decisions"] = rca.get("investigation_checklist") or [
        "Confirm secure API choice for this stack"
    ]
    record["validation_requirements"] = knowledge.get("regression_requirements")
    record["preferred_patch_mode"] = knowledge.get("patch_mode_default") or MANUAL_GUIDANCE
    record["scenario_replay_refs"] = rca.get("scenario_replay_refs") or []
    record["confidence"] = rca.get("confidence")

    ai_result = None
    if allow_ai:
        provider = get_provider(ai_provider or ("local_template" if not share_external else "external_http"))
        ctx = build_remediation_context(
            rca=rca,
            knowledge=knowledge,
            allow_external_share=share_external,
        )
        ai_result = provider.propose(ctx)
        record["ai_assistance"] = {
            "provider": getattr(provider, "name", "unknown"),
            "ok": bool(ai_result.get("ok")),
            "error": ai_result.get("error"),
            "proposal": ai_result.get("proposal"),
        }
        if ai_result.get("ok") and ai_result.get("proposal"):
            prop = ai_result["proposal"]
            record["recommended_fix"] = prop.get("recommended_fix") or record["recommended_fix"]
            record["alternative_fixes"] = prop.get("alternative_fixes") or record["alternative_fixes"]
            record["required_developer_decisions"] = (
                prop.get("developer_decisions") or record["required_developer_decisions"]
            )

    if rca.get("can_propose_remediation"):
        record["status"] = RECOMMENDATION_READY
    elif rca.get("confidence") == "INSUFFICIENT_EVIDENCE":
        record["status"] = IDENTIFIED
        record["recommended_fix"] = None
        record["preferred_patch_mode"] = MANUAL_GUIDANCE
    else:
        record["status"] = REQUIRES_REVIEW

    # Supersede prior open remediations for same finding
    rows = _meta_list(a, "remediation_records")
    for prev in rows:
        if prev.get("finding_id") == f.check_id and prev.get("status") not in {
            APPROVED,
            REJECTED,
            SUPERSEDED,
        }:
            prev["status"] = SUPERSEDED
            prev["updated_at"] = _now()
    rows.append(record)
    _save_meta_list(a, "remediation_records", rows)

    return {
        "ok": True,
        "remediation": record,
        "limitation": (
            "Remediation is a proposal record — not applied to the repository and not a verified fix"
        ),
    }


def generate_patch(
    assessment_id: str,
    remediation_id: str,
    *,
    repo_path: str | None = None,
    mode: str | None = None,
    allow_ai: bool = False,
    share_external: bool = False,
    ai_provider: str | None = None,
) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found", "detail": assessment_id}
    insp = inspect_remediation(assessment_id, remediation_id)
    if not insp.get("ok"):
        return insp
    rem = insp["remediation"]
    rca = rem.get("root_cause_analysis") or {}
    repo = repo_path or rem.get("repo_path")

    ai_proposal = None
    requested = (mode or rem.get("preferred_patch_mode") or MANUAL_GUIDANCE).upper()
    if requested == AI_ASSISTED or allow_ai:
        provider = get_provider(ai_provider or "local_template")
        ctx = build_remediation_context(
            rca=rca,
            knowledge=rca.get("knowledge") or {},
            allow_external_share=share_external,
        )
        ai_raw = provider.propose(ctx)
        if ai_raw.get("ok"):
            ai_proposal = ai_raw.get("proposal")
            requested = AI_ASSISTED
        elif requested == AI_ASSISTED:
            return {
                "ok": False,
                "error": ai_raw.get("error") or "ai_failed",
                "detail": ai_raw,
            }

    existing = [
        p.get("unified_diff")
        for p in _meta_list(a, "patch_proposals")
        if p.get("unified_diff") and p.get("status") not in {REJECTED, SUPERSEDED}
    ]
    patch = generate_patch_proposal(
        remediation=rem,
        rca=rca,
        repo_path=repo,
        mode=requested,
        ai_proposal=ai_proposal,
        existing_diffs=[d for d in existing if isinstance(d, str)],
    )
    if patch.get("unified_diff"):
        patch["content_fingerprint"] = content_fingerprint(patch.get("unified_diff"))
    patch["status"] = PATCH_GENERATED if patch.get("ok") else REQUIRES_REVIEW
    patch["updated_at"] = _now()

    # Update remediation status
    rows = _meta_list(a, "remediation_records")
    for r in rows:
        if r.get("remediation_id") == rem.get("remediation_id"):
            if patch.get("ok"):
                r["status"] = PATCH_GENERATED if patch.get("unified_diff") else RECOMMENDATION_READY
            r["updated_at"] = _now()
            r["latest_patch_id"] = patch.get("patch_id")
    patches = _meta_list(a, "patch_proposals")
    patches.append(patch)
    meta = dict(a.meta or {})
    meta["remediation_records"] = rows[-200:]
    meta["patch_proposals"] = patches[-200:]
    a.meta = meta
    save_assessment(a)

    return {
        "ok": bool(patch.get("ok")),
        "patch": patch,
        "limitation": "Patch is a proposal artifact only — working tree unchanged",
    }


def inspect_patch(assessment_id: str, patch_id: str) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found", "detail": assessment_id}
    for p in _meta_list(a, "patch_proposals"):
        if p.get("patch_id") == patch_id:
            vals = [
                v
                for v in _meta_list(a, "patch_validations")
                if v.get("patch_id") == patch_id
            ]
            return {"ok": True, "patch": p, "validations": vals}
    return {"ok": False, "error": "patch_not_found", "detail": patch_id}


def validate_patch(
    assessment_id: str,
    patch_id: str,
    *,
    repo_path: str | None = None,
    allow_run_tests: bool = False,
) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found", "detail": assessment_id}
    insp = inspect_patch(assessment_id, patch_id)
    if not insp.get("ok"):
        return insp
    patch = insp["patch"]
    rem = None
    for r in _meta_list(a, "remediation_records"):
        if r.get("remediation_id") == patch.get("remediation_id"):
            rem = r
            break
    rca = (rem or {}).get("root_cause_analysis")
    result = validate_levels(
        patch,
        repo_path=repo_path or (rem or {}).get("repo_path"),
        rca=rca,
        max_level=VAL_L1_STRUCTURAL,
        allow_run_tests=allow_run_tests,
    )
    # Keep Phase 19 shape fields for compatibility
    structural = result.get("structural") or {}
    result["validation_id"] = structural.get("validation_id") or str(uuid4())
    result["patch_id"] = patch.get("patch_id")
    result["created_at"] = _now()
    result["assessment_id"] = assessment_id
    result["checks"] = list(structural.get("checks") or [])
    if allow_run_tests:
        result["checks"].append(
            {
                "name": "project_tests",
                "ok": False,
                "detail": "refused_unsafe_test_execution",
                "limitation": "Phase 20 does not execute repository test scripts on the host",
            }
        )

    # Persist validation + update statuses (never FIXED on finding)
    vals = _meta_list(a, "patch_validations")
    vals.append(result)
    patches = _meta_list(a, "patch_proposals")
    for p in patches:
        if p.get("patch_id") == patch_id:
            p["last_validation"] = result
            p["status"] = result.get("outcome")
            p["updated_at"] = _now()
    rows = _meta_list(a, "remediation_records")
    for r in rows:
        if r.get("remediation_id") == patch.get("remediation_id"):
            if result.get("outcome") == VALIDATION_PASSED:
                r["status"] = REQUIRES_REVIEW
            elif result.get("outcome") == VALIDATION_FAILED:
                r["status"] = VALIDATION_FAILED
            elif result.get("outcome") == VALIDATION_PENDING:
                r["status"] = VALIDATION_PENDING
            r["updated_at"] = _now()
    meta = dict(a.meta or {})
    meta["patch_validations"] = vals[-200:]
    meta["patch_proposals"] = patches
    meta["remediation_records"] = rows
    a.meta = meta
    save_assessment(a)

    # Phase 18 verification linkage (plan only)
    result["verification_plan"] = {
        "finding_id": patch.get("finding_id") or patch.get("check_id"),
        "scenario_refs": (rem or {}).get("scenario_replay_refs") or [],
        "note": (
            "After a developer applies the change outside Security Coach, "
            "use verify replay / verify finding — patch validation alone never yields FIXED"
        ),
        "finding_fixed": False,
    }
    return {"ok": True, "validation": result}


def decide_patch(
    assessment_id: str,
    patch_id: str,
    *,
    approve: bool,
    reviewer: str,
    notes: str = "",
) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found", "detail": assessment_id}
    insp = inspect_patch(assessment_id, patch_id)
    if not insp.get("ok"):
        return insp
    patch = insp["patch"]
    decision = {
        "decision_id": str(uuid4()),
        "patch_id": patch_id,
        "remediation_id": patch.get("remediation_id"),
        "decision": APPROVED if approve else REJECTED,
        "reviewer": reviewer,
        "notes": (notes or "")[:500],
        "timestamp": _now(),
        "validation_id": (patch.get("last_validation") or {}).get("validation_id"),
        "applied_to_worktree": False,
        "verified_fix": False,
    }
    decisions = _meta_list(a, "remediation_decisions")
    decisions.append(decision)
    patches = _meta_list(a, "patch_proposals")
    for p in patches:
        if p.get("patch_id") == patch_id:
            p["decision"] = decision
            p["status"] = decision["decision"]
            p["updated_at"] = _now()
    rows = _meta_list(a, "remediation_records")
    for r in rows:
        if r.get("remediation_id") == patch.get("remediation_id"):
            r["status"] = decision["decision"]
            r["updated_at"] = _now()
    meta = dict(a.meta or {})
    meta["remediation_decisions"] = decisions[-200:]
    meta["patch_proposals"] = patches
    meta["remediation_records"] = rows
    a.meta = meta
    save_assessment(a)
    return {
        "ok": True,
        "decision": decision,
        "limitation": (
            "Approval records reviewer intent only — does not apply the patch or verify the fix"
        ),
    }


def remediation_history(assessment_id: str, *, limit: int = 50) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found", "detail": assessment_id}
    return {
        "ok": True,
        "assessment_id": assessment_id,
        "remediations": _meta_list(a, "remediation_records")[-limit:],
        "patches": _meta_list(a, "patch_proposals")[-limit:],
        "validations": _meta_list(a, "patch_validations")[-limit:],
        "decisions": _meta_list(a, "remediation_decisions")[-limit:],
    }


def verification_linkage(assessment_id: str, remediation_id: str) -> dict[str, Any]:
    """Map remediation → Phase 18 replay expectations (no FIXED claim)."""
    insp = inspect_remediation(assessment_id, remediation_id)
    if not insp.get("ok"):
        return insp
    rem = insp["remediation"]
    return {
        "ok": True,
        "lifecycle": [
            "Finding",
            "Remediation",
            "Patch Proposal",
            "Patch Validation",
            "Developer Approval",
            "Apply in Isolation (Phase 20)",
            "Security Replay (Phase 18)",
            "Verified Fix (evidence only — live target)",
        ],
        "finding_id": rem.get("finding_id"),
        "scenario_refs": rem.get("scenario_replay_refs") or [],
        "expected_post_fix_behavior": "Originating check should move Fail→Pass under comparable replay",
        "not_sufficient_for_fixed": [
            "patch_generated",
            "patch_approved",
            "patch_applied_in_isolation",
            "diff_looks_correct",
            "static_validation_passed",
            "build_succeeded",
            "finding_absent_from_report",
        ],
    }


def workspace_create(
    *,
    source_repo: str,
    assessment_id: str | None = None,
    patch_id: str | None = None,
    operator: str = "operator",
) -> dict[str, Any]:
    result = create_workspace(
        source_repo=source_repo,
        assessment_id=assessment_id,
        patch_id=patch_id,
        operator=operator,
    )
    if result.get("ok") and assessment_id:
        a = get_assessment(assessment_id)
        if a:
            rows = _meta_list(a, "workspaces")
            rows.append(result["workspace"])
            _save_meta_list(a, "workspaces", rows)
    return result


def workspace_inspect(workspace_id: str) -> dict[str, Any]:
    return load_workspace(workspace_id)


def workspace_list(*, limit: int = 50) -> dict[str, Any]:
    return list_workspaces(limit=limit)


def workspace_cleanup(
    workspace_id: str,
    *,
    confirm_cleanup: bool = False,
    operator: str = "operator",
    assessment_id: str | None = None,
) -> dict[str, Any]:
    result = cleanup_workspace(
        workspace_id, confirm_cleanup=confirm_cleanup, operator=operator
    )
    if result.get("ok") and assessment_id:
        a = get_assessment(assessment_id)
        if a:
            rows = _meta_list(a, "workspaces")
            for w in rows:
                if w.get("workspace_id") == workspace_id:
                    w["status"] = "CLEANED"
                    w["cleaned_at"] = _now()
            _save_meta_list(a, "workspaces", rows)
    return result


def patch_preview(assessment_id: str, patch_id: str) -> dict[str, Any]:
    insp = inspect_patch(assessment_id, patch_id)
    if not insp.get("ok"):
        return insp
    return preview_patch(insp["patch"])


def patch_apply(
    assessment_id: str,
    patch_id: str,
    *,
    workspace_id: str,
    confirm_apply: bool = False,
    operator: str = "operator",
) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found", "detail": assessment_id}
    insp = inspect_patch(assessment_id, patch_id)
    if not insp.get("ok"):
        return insp
    patch = insp["patch"]
    decision = patch.get("decision")
    if not decision:
        # look up latest decision record
        for d in reversed(_meta_list(a, "remediation_decisions")):
            if d.get("patch_id") == patch_id:
                decision = d
                break
    result = apply_patch_in_workspace(
        workspace_id=workspace_id,
        patch=patch,
        approved_decision=decision,
        confirm_apply=confirm_apply,
        operator=operator,
        expected_fingerprint=patch.get("content_fingerprint"),
    )
    apps = _meta_list(a, "patch_applications")
    apps.append(
        {
            "at": _now(),
            "patch_id": patch_id,
            "workspace_id": workspace_id,
            "operator": operator,
            "ok": bool(result.get("ok")),
            "error": result.get("error"),
            "applied_files": result.get("applied_files"),
            "verification_status": result.get("verification_status"),
            "original_repo_untouched": result.get("original_repo_untouched", True),
        }
    )
    meta = dict(a.meta or {})
    meta["patch_applications"] = apps[-200:]
    if result.get("ok"):
        patches = _meta_list(a, "patch_proposals")
        for p in patches:
            if p.get("patch_id") == patch_id:
                p["applied_workspace_id"] = workspace_id
                p["application"] = result
                p["updated_at"] = _now()
        meta["patch_proposals"] = patches
    a.meta = meta
    save_assessment(a)
    return result


def remediation_verify(
    assessment_id: str,
    remediation_id: str,
    *,
    authorization_confirmed: bool = False,
    allow_browser: bool | None = None,
    allow_api_probes: bool | None = None,
    run_replay: bool = True,
    operator: str = "operator",
) -> dict[str, Any]:
    """End-to-end remediation verification report (+ optional Phase 18 replay)."""
    insp = inspect_remediation(assessment_id, remediation_id)
    if not insp.get("ok"):
        return insp
    rem = insp["remediation"]
    patches = insp.get("patches") or []
    patch = patches[-1] if patches else {}
    workspace = None
    ws_id = patch.get("applied_workspace_id")
    if ws_id:
        loaded = load_workspace(ws_id)
        if loaded.get("ok"):
            workspace = loaded["workspace"]

    replay = None
    if run_replay:
        replay = attempt_scenario_replay_for_remediation(
            assessment_id=assessment_id,
            remediation=rem,
            authorization_confirmed=authorization_confirmed,
            allow_browser=allow_browser,
            allow_api_probes=allow_api_probes,
            authorized_by=operator,
        )
        if workspace and authorization_confirmed:
            validate_levels(
                patch,
                repo_path=workspace.get("source_repo"),
                workspace_path=workspace.get("workspace_path"),
                rca=rem.get("root_cause_analysis"),
                max_level=VAL_L5_SECURITY_REPLAY,
                run_security_replay=True,
                security_replay_result=replay,
            )

    report = build_isolated_verification_report(
        assessment_id=assessment_id,
        remediation=rem,
        patch=patch,
        workspace=workspace,
        replay_result=replay,
    )
    a = get_assessment(assessment_id)
    if a:
        hist = _meta_list(a, "remediation_verifications")
        hist.append(report)
        _save_meta_list(a, "remediation_verifications", hist)
    return {"ok": True, "report": report, "replay": replay}


def remediation_report(assessment_id: str, remediation_id: str) -> dict[str, Any]:
    """Structured lifecycle report for dashboards/CLI."""
    insp = inspect_remediation(assessment_id, remediation_id)
    if not insp.get("ok"):
        return insp
    rem = insp["remediation"]
    a = get_assessment(assessment_id)
    apps = [
        x
        for x in _meta_list(a, "patch_applications")  # type: ignore[arg-type]
        if any(
            p.get("patch_id") == x.get("patch_id")
            for p in (insp.get("patches") or [])
        )
    ] if a else []
    ver = [
        v
        for v in (_meta_list(a, "remediation_verifications") if a else [])
        if v.get("remediation_id") == rem.get("remediation_id")
    ]
    return {
        "ok": True,
        "remediation_status": rem.get("status"),
        "finding_id": rem.get("finding_id"),
        "confidence": rem.get("confidence"),
        "patches": [
            {
                "patch_id": p.get("patch_id"),
                "mode": p.get("mode"),
                "status": p.get("status"),
                "files": p.get("affected_files"),
                "approved": (p.get("decision") or {}).get("decision") == APPROVED,
                "applied_workspace_id": p.get("applied_workspace_id"),
            }
            for p in (insp.get("patches") or [])
        ],
        "applications": apps,
        "verifications": ver[-5:],
        "distinctions": {
            "detected": True,
            "analyzed": bool(rem.get("root_cause_analysis")),
            "proposed": bool(insp.get("patches")),
            "validated": any(
                (p.get("last_validation") or {}).get("outcome") == VALIDATION_PASSED
                for p in (insp.get("patches") or [])
            ),
            "approved": any(
                (p.get("decision") or {}).get("decision") == APPROVED
                for p in (insp.get("patches") or [])
            ),
            "isolated_applied": bool(apps and apps[-1].get("ok")),
            # Legacy aliases
            "applied_in_isolation": bool(apps and apps[-1].get("ok")),
            "validated_in_isolation": any(
                (p.get("last_validation") or {}).get("outcome") == VALIDATION_PASSED
                for p in (insp.get("patches") or [])
            ),
            "security_replay_completed": bool(ver),
            # Never inferred from isolation alone
            "fixed": False,
            "fix_verified": False,
            "deployed": False,
            "live_verified": False,
        },
        "lifecycle_legend": {
            "detected": "Finding recorded with evidence",
            "analyzed": "RCA / remediation record generated",
            "proposed": "Patch or guidance proposal exists",
            "validated": "Static patch validation passed (not a security FIXED claim)",
            "approved": "Human recorded APPROVED (does not apply or verify)",
            "isolated_applied": "Applied inside directory-copy workspace only",
            "fixed": "Requires Phase 18 FIXED with sufficient evidence — never from apply alone",
            "live_verified": "Authorized re-assessment of the live/maintainer target",
        },
        "remaining_risks": rem.get("required_developer_decisions") or [],
        "manual_steps": [
            "Promote isolated changes manually if desired",
            "Re-assess authorized live target",
            "Confirm Phase 18 replay FIXED with sufficient evidence",
        ],
    }


class RemediationService:
    list = staticmethod(list_remediations)
    inspect = staticmethod(inspect_remediation)
    generate = staticmethod(generate_remediation)
    generate_patch = staticmethod(generate_patch)
    inspect_patch = staticmethod(inspect_patch)
    validate_patch = staticmethod(validate_patch)
    decide = staticmethod(decide_patch)
    history = staticmethod(remediation_history)
    verification_linkage = staticmethod(verification_linkage)
    workspace_create = staticmethod(workspace_create)
    workspace_inspect = staticmethod(workspace_inspect)
    workspace_list = staticmethod(workspace_list)
    workspace_cleanup = staticmethod(workspace_cleanup)
    patch_preview = staticmethod(patch_preview)
    patch_apply = staticmethod(patch_apply)
    remediation_verify = staticmethod(remediation_verify)
    remediation_report = staticmethod(remediation_report)


remediation_service = RemediationService()
