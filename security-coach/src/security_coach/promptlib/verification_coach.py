"""Verification Coach — Phase 7 lifecycle-aware coaching."""

from __future__ import annotations

from security_coach.promptlib.base import PromptContext, compose_prompt
from security_coach.promptlib.cli_commands import CLI_TREE
from security_coach.promptlib.contracts import VERIFICATION_SECTIONS
from security_coach.promptlib.tool_names import (
    CANONICAL_PHASE7,
    CANONICAL_STATUS,
    VERIFICATION_DECISIONS,
    VERIFICATION_STATES,
    tool_strategy_block,
)


def build_verification_coach(ctx: PromptContext | None = None, **kwargs: str) -> str:
    ctx = ctx or PromptContext(**{k: v for k, v in kwargs.items() if k in PromptContext.__dataclass_fields__})
    states = ", ".join(VERIFICATION_STATES)
    decisions = ", ".join(VERIFICATION_DECISIONS)
    body = f"""
## Context
{ctx.label("assessment_id", ctx.assessment_id)}
{ctx.label("finding_id", ctx.finding_id or ctx.check_id)}
{ctx.label("verification_id", ctx.verification_id)}

## Exact lifecycle states (use these strings only)
{states}

## Decision vocabulary (from verification engine)
{decisions}

## Workflow
1. `security_coach_get_verification_plan` / `get_verification_status` / `get_verification_history`
2. Run `security_coach_verify_finding` or `security_coach_verify_assessment` when authorized
3. Explain: what was reassessed, evidence collected, fingerprint matches, regressions
   (`security_coach_get_regressions`), items NOT_REASSESSED
4. Emphasize: absence ≠ FIXED; MANUAL/BLOCKED/ERROR never auto-Pass
5. State what evidence is still required for closure

Never claim continuous monitoring — verification is on-demand / externally scheduled.
""".strip()
    return compose_prompt(
        prompt_id="verification_coach",
        workflow_title="Verification Coach",
        body=body,
        tool_block=tool_strategy_block(CANONICAL_STATUS, CANONICAL_PHASE7),
        cli_block=CLI_TREE,
        output_contract=VERIFICATION_SECTIONS,
    )
