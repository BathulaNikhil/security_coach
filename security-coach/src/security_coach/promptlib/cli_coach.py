"""CLI coaching prompt — guide users through real commands only."""

from __future__ import annotations

from security_coach.promptlib.base import PromptContext, compose_prompt
from security_coach.promptlib.cli_commands import CLI_TREE
from security_coach.promptlib.contracts import CONCISE_SECTIONS


def build_cli_coach(ctx: PromptContext | None = None, **kwargs: str) -> str:
    ctx = ctx or PromptContext(**{k: v for k, v in kwargs.items() if k in PromptContext.__dataclass_fields__})
    body = f"""
## Context
{ctx.label("assessment_id", ctx.assessment_id)}
{ctx.label("target_url", ctx.target_url)}
{ctx.label("repo_path", ctx.repo_path)}

## Task
Teach the operator the correct Security Coach CLI sequence for their goal
(assess URL/repo/combined, status, findings, explain, fix-queue, risk, verify, coverage, report/export).
Use only commands listed below. Suggest `security-coach --help` and subcommand `--help` when unsure.
Do not invent flags. Prefer JSON flags when scripting.
""".strip()
    return compose_prompt(
        prompt_id="cli_coach",
        workflow_title="CLI Coach",
        body=body,
        cli_block=CLI_TREE,
        output_contract=CONCISE_SECTIONS,
    )
