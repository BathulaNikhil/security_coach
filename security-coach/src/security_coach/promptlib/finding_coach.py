"""Finding Coach — evidence-driven explanation of a single finding."""

from __future__ import annotations

from security_coach.promptlib.base import PromptContext, compose_prompt, optional
from security_coach.promptlib.cli_commands import CLI_FINDING_FLOW, CLI_TREE
from security_coach.promptlib.contracts import STANDARD_SECTIONS
from security_coach.promptlib.tool_names import (
    CANONICAL_PHASE5,
    CANONICAL_PHASE6,
    CANONICAL_PHASE7,
    CANONICAL_STATUS,
    tool_strategy_block,
)


def build_finding_coach(ctx: PromptContext | None = None, **kwargs: str) -> str:
    ctx = ctx or PromptContext(**{k: v for k, v in kwargs.items() if k in PromptContext.__dataclass_fields__})
    finding_key = optional(ctx.finding_id or ctx.check_id)
    body = f"""
## Context
{ctx.label("assessment_id", ctx.assessment_id)}
{ctx.label("finding_id / check_id", finding_key if finding_key != "Unknown — retrieve via tools" else None)}
{ctx.label("stack", ctx.stack)}
{ctx.label("target_url", ctx.target_url)}
{ctx.label("repo_path", ctx.repo_path)}

## Workflow (call tools — do not invent)
1. `security_coach_get_finding` (or get_findings) for the finding record.
2. `security_coach_get_evidence` for supporting evidence (already redacted).
3. `security_coach_explain_finding` for attack-path style narrative.
4. `security_coach_get_finding_risk` + `security_coach_get_finding_confidence` + `security_coach_explain_risk_score`.
5. Map controls via finding fields + `security_coach_get_control` / `security_coach_get_control_applicability`.
6. `security_coach_get_control_evidence_policy` for Pass evidence requirements.
7. `security_coach_get_remediation` + `security_coach_get_manual_procedure` as needed.
8. `security_coach_get_verification_plan` / history for lifecycle state.
9. Explain trust boundary, impact, stack-specific fix, verify steps, expected Pass evidence, limitations.

If assessment_id or finding id is Unknown, ask for them or use fix-queue / list tools first.
""".strip()
    cli = CLI_TREE + "\n\nSuggested CLI:\n" + "\n".join(f"- `{c}`" for c in CLI_FINDING_FLOW)
    return compose_prompt(
        prompt_id="finding_coach",
        workflow_title="Finding Coach",
        body=body,
        tool_block=tool_strategy_block(
            CANONICAL_STATUS, CANONICAL_PHASE5, CANONICAL_PHASE6, CANONICAL_PHASE7
        ),
        cli_block=cli,
        output_contract=STANDARD_SECTIONS,
    )


def harden_finding(finding_id: str, stack: str) -> str:
    """Legacy MCP prompt signature — upgraded body."""
    return build_finding_coach(PromptContext(finding_id=finding_id, check_id=finding_id, stack=stack))
