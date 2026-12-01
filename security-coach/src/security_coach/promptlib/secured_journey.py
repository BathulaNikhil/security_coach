"""Secured Journey Coach — progress toward Secured without awarding the badge."""

from __future__ import annotations

from security_coach.promptlib.base import PromptContext, compose_prompt
from security_coach.promptlib.cli_commands import CLI_TREE
from security_coach.promptlib.contracts import CONCISE_SECTIONS
from security_coach.promptlib.tool_names import (
    CANONICAL_PHASE5,
    CANONICAL_PHASE7,
    CANONICAL_STATUS,
    tool_strategy_block,
)


def build_secured_journey_coach(ctx: PromptContext | None = None, **kwargs: str) -> str:
    ctx = ctx or PromptContext(**{k: v for k, v in kwargs.items() if k in PromptContext.__dataclass_fields__})
    body = f"""
## Context
{ctx.label("assessment_id", ctx.assessment_id)}
{ctx.label("stack", ctx.stack)}

## Guide toward Secured (services remain source of truth)
1. `security_coach_get_status` — read badge/progress/meta.secured; do not override
2. Show unresolved FAIL, MANUAL, BLOCKED, ERROR from findings / fix-queue
3. Explain Pass vs justified N/A requirements (`get_control_evidence_policy`)
4. Identify stale evidence / verification requirements
5. Show actual progress fields from tools
6. List what remains before Secured

Never award or claim Secured from reasoning alone.
""".strip()
    return compose_prompt(
        prompt_id="secured_journey",
        workflow_title="Secured Journey Coach",
        body=body,
        tool_block=tool_strategy_block(CANONICAL_STATUS, CANONICAL_PHASE5, CANONICAL_PHASE7),
        cli_block=CLI_TREE,
        output_contract=CONCISE_SECTIONS,
    )
