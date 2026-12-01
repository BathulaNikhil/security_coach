"""Assessment Coach — explain a completed (or partial) assessment honestly."""

from __future__ import annotations

from security_coach.promptlib.base import PromptContext, compose_prompt
from security_coach.promptlib.cli_commands import CLI_TREE
from security_coach.promptlib.contracts import ASSESSMENT_SECTIONS
from security_coach.promptlib.tool_names import (
    CANONICAL_ASSESS,
    CANONICAL_PHASE5,
    CANONICAL_REPORT,
    CANONICAL_STATUS,
    tool_strategy_block,
)


def build_assessment_coach(ctx: PromptContext | None = None, **kwargs: str) -> str:
    ctx = ctx or PromptContext(**{k: v for k, v in kwargs.items() if k in PromptContext.__dataclass_fields__})
    body = f"""
## Context
{ctx.label("assessment_id", ctx.assessment_id)}
{ctx.label("target_url", ctx.target_url)}
{ctx.label("repo_path", ctx.repo_path)}
{ctx.label("stack", ctx.stack)}

## Explain (from tools only)
- Assessment scope and mode (url / repo / combined)
- Engines executed
- Applicable vs non-applicable controls (`get_control_applicability`, coverage tools)
- Automated / partial / manual / unsupported coverage — **not** assurance
- Findings and evidence summary
- Blocked checks and errors
- Explicit assessment limitations

If no assessment_id, guide running the correct assess tool first, then continue.
Distinguish assessed coverage from actual security posture.
""".strip()
    return compose_prompt(
        prompt_id="assessment_coach",
        workflow_title="Assessment Coach",
        body=body,
        tool_block=tool_strategy_block(
            CANONICAL_ASSESS, CANONICAL_STATUS, CANONICAL_PHASE5, CANONICAL_REPORT
        ),
        cli_block=CLI_TREE,
        output_contract=ASSESSMENT_SECTIONS,
    )


def build_run_206_assessment(target_url: str) -> str:
    """MCP prompt: full hardening loop toward Secured (evidence-driven)."""
    ctx = PromptContext(target_url=target_url)
    body = f"""
## Goal
Harden `{ctx.target_url}` toward badge Secured (all applicable controls Pass or justified N/A).
Secured is computed only by Security Coach status services — never invent it.

## Loop
1. `security_coach_assess_url(target_url=..., authorization_confirmed=true, profile='comprehensive')` — must pass authorization_confirmed=true (omit does not grant permission)
   (or assess_repo / assess_project when appropriate)
2. `security_coach_get_status` + `security_coach_get_fix_queue` + `security_coach_get_remediation_priorities`
3. For each priority item: remediation tools → apply fix → `security_coach_verify_finding` /
   `security_coach_submit_manual_result` when manual
4. `security_coach_get_regressions` after changes
5. `security_coach_generate_report` / export when looping pauses
Never invent Pass. No exploit payloads.
""".strip()
    return compose_prompt(
        prompt_id="run_206_assessment",
        workflow_title="Run 206 Assessment Journey",
        body=body,
        tool_block=tool_strategy_block(
            CANONICAL_ASSESS, CANONICAL_STATUS, CANONICAL_PHASE5, CANONICAL_REPORT
        ),
        cli_block=CLI_TREE,
        output_contract=ASSESSMENT_SECTIONS,
    )
