"""Canonical MCP tool names for prompts (must match mcp/server.py registrations)."""

from __future__ import annotations

# Prefer these in all new prompts. Legacy aliases still work but are not preferred.
CANONICAL_ASSESS = (
    "security_coach_assess_url",
    "security_coach_assess_repo",
    "security_coach_assess_project",
    "security_coach_auth_prerequisites",
    "security_coach_openapi_inventory",
    "security_coach_discover_inputs",
    "security_coach_browser_inspect",
)

CANONICAL_STATUS = (
    "security_coach_get_status",
    "security_coach_get_findings",
    "security_coach_get_finding",
    "security_coach_explain_finding",
    "security_coach_get_evidence",
    "security_coach_get_remediation",
    "security_coach_get_fix_queue",
    "security_coach_get_verification_steps",
)

CANONICAL_REPORT = (
    "security_coach_compare_assessments",
    "security_coach_generate_report",
    "security_coach_export_assessment",
)

CANONICAL_CATALOG = (
    "security_coach_get_catalog",
    "security_coach_get_control",
    "security_coach_get_coverage",
    "security_coach_validate_catalog",
    "security_coach_get_pending_manual_checks",
    "security_coach_submit_manual_result",
    "security_coach_server_info",
)

CANONICAL_PHASE5 = (
    "security_coach_get_control_coverage",
    "security_coach_get_control_evidence_policy",
    "security_coach_get_manual_procedure",
    "security_coach_get_control_applicability",
    "security_coach_get_coverage_breakdown",
)

CANONICAL_PHASE6 = (
    "security_coach_get_risk_overview",
    "security_coach_get_finding_risk",
    "security_coach_get_finding_confidence",
    "security_coach_get_correlations",
    "security_coach_get_duplicate_groups",
    "security_coach_get_attack_paths",
    "security_coach_get_remediation_priorities",
    "security_coach_explain_risk_score",
    "security_coach_compare_risk_snapshots",
)

CANONICAL_PHASE7 = (
    "security_coach_verify_assessment",
    "security_coach_verify_finding",
    "security_coach_get_verification_plan",
    "security_coach_get_verification_status",
    "security_coach_get_verification_history",
    "security_coach_get_regressions",
    "security_coach_get_verification_report",
)

CANONICAL_PHASE18: tuple[str, ...] = (
    "security_coach_list_scenarios",
    "security_coach_inspect_scenario",
    "security_coach_replay_scenario",
    "security_coach_compare_scenario",
    "security_coach_scenario_replay_history",
)

CANONICAL_PHASE19: tuple[str, ...] = (
    "security_coach_list_remediations",
    "security_coach_inspect_remediation",
    "security_coach_generate_remediation",
    "security_coach_generate_patch",
    "security_coach_inspect_patch",
    "security_coach_validate_patch",
    "security_coach_decide_patch",
    "security_coach_remediation_history",
    "security_coach_remediation_verify_plan",
)

CANONICAL_PHASE20: tuple[str, ...] = (
    "security_coach_workspace_create",
    "security_coach_workspace_inspect",
    "security_coach_workspace_list",
    "security_coach_workspace_cleanup",
    "security_coach_patch_preview",
    "security_coach_patch_apply",
    "security_coach_remediation_verify",
    "security_coach_remediation_report",
)

ALL_CANONICAL: tuple[str, ...] = (
    CANONICAL_ASSESS
    + CANONICAL_STATUS
    + CANONICAL_REPORT
    + CANONICAL_CATALOG
    + CANONICAL_PHASE5
    + CANONICAL_PHASE6
    + CANONICAL_PHASE7
    + CANONICAL_PHASE18
    + CANONICAL_PHASE19
    + CANONICAL_PHASE20
)

# Legacy aliases still registered — prompts may mention for compatibility notes only.
LEGACY_ALIASES: dict[str, str] = {
    "assess_url": "security_coach_assess_url",
    "assess_repository": "security_coach_assess_repo",
    "assess_project": "security_coach_assess_project",
    "fix_queue_tool": "security_coach_get_fix_queue",
    "secured_status_tool": "security_coach_get_status",
    "get_fix_guidance_tool": "security_coach_get_remediation",
    "get_procedure_tool": "security_coach_get_manual_procedure",
    "verify_assessment_tool": "security_coach_verify_assessment",
    "get_attack_path": "security_coach_explain_finding",
    "map_checklist_to_wstg_tool": "map_checklist_to_wstg_tool",  # legacy-only helper
}


def tool_strategy_block(*groups: tuple[str, ...], header: str = "Preferred MCP tools") -> str:
    names = []
    for g in groups:
        names.extend(g)
    # de-dupe preserve order
    seen: set[str] = set()
    ordered: list[str] = []
    for n in names:
        if n not in seen:
            seen.add(n)
            ordered.append(n)
    bullets = "\n".join(f"- `{n}`" for n in ordered)
    return (
        f"## {header}\n"
        "Discover tools if needed (`security_coach_server_info`). Use only registered tools.\n"
        "If a tool is unavailable, say so and fall back to CLI equivalents — never fabricate results.\n"
        f"{bullets}"
    )


VERIFICATION_STATES = (
    "OPEN",
    "IN_REMEDIATION",
    "READY_FOR_VERIFICATION",
    "VERIFICATION_PENDING",
    "VERIFICATION_PASSED",
    "VERIFICATION_FAILED",
    "VERIFICATION_BLOCKED",
    "REOPENED",
    "ACCEPTED_RISK",
)

VERIFICATION_DECISIONS = (
    "FIXED",
    "STILL_PRESENT",
    "PARTIALLY_FIXED",
    "REGRESSION",
    "BLOCKED",
    "INCONCLUSIVE",
    "NOT_REASSESSED",
)
