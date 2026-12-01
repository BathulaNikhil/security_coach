"""Next Gap Coach — prioritize the next remediation item using risk policy."""

from __future__ import annotations

from security_coach.promptlib.base import PromptContext, compose_prompt, optional
from security_coach.promptlib.cli_commands import CLI_TREE
from security_coach.promptlib.contracts import CONCISE_SECTIONS
from security_coach.promptlib.tool_names import (
    CANONICAL_ASSESS,
    CANONICAL_PHASE6,
    CANONICAL_PHASE7,
    CANONICAL_STATUS,
    tool_strategy_block,
)


def build_next_gap_coach(ctx: PromptContext | None = None, **kwargs: str) -> str:
    ctx = ctx or PromptContext(**{k: v for k, v in kwargs.items() if k in PromptContext.__dataclass_fields__})
    body = f"""
## Context
{ctx.label("assessment_id", ctx.assessment_id)}
{ctx.label("target_url", ctx.target_url)}
{ctx.label("repo_path", ctx.repo_path)}
{ctx.label("stack", ctx.stack)}

## Workflow
1. If no assessment_id: run the appropriate assess tool (`security_coach_assess_url` /
   `security_coach_assess_repo` / `security_coach_assess_project`) with authorization_confirmed
   for URL targets you are allowed to test.
2. `security_coach_get_status` — note badge/progress; never invent Secured.
3. `security_coach_get_fix_queue` AND `security_coach_get_remediation_priorities`.
4. Prioritize using **risk policy**, not a blind Fail>Blocked>Manual rule:
   - Consider severity, exploitability signals, confidence, and remediation priority from tools.
   - FAIL / BLOCKED / MANUAL may reorder based on risk-v1 priorities.
5. Explain why the chosen item is next.
6. `security_coach_get_remediation` / `security_coach_get_manual_procedure` / control mapping tools.
7. Provide step-by-step fix + verification requirements (`security_coach_get_verification_steps` /
   `security_coach_verify_finding` when ready).
8. Refresh status only via tools after real changes. Never fabricate Pass.

Target: {optional(ctx.target_url, "Unknown URL — use assessment_id or repo_path")}
Stack: {optional(ctx.stack)}
""".strip()
    return compose_prompt(
        prompt_id="next_gap_coach",
        workflow_title="Next Gap Coach",
        body=body,
        tool_block=tool_strategy_block(
            CANONICAL_ASSESS, CANONICAL_STATUS, CANONICAL_PHASE6, CANONICAL_PHASE7
        ),
        cli_block=CLI_TREE,
        output_contract=CONCISE_SECTIONS,
    )


def next_gap(target_url: str, stack: str) -> str:
    """Legacy MCP prompt signature — upgraded body."""
    return build_next_gap_coach(PromptContext(target_url=target_url, stack=stack))
