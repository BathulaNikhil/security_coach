"""Report Coach — structured reports from persisted assessment data only."""

from __future__ import annotations

from security_coach.promptlib.base import PromptContext, compose_prompt, optional
from security_coach.promptlib.cli_commands import CLI_TREE
from security_coach.promptlib.contracts import REPORT_SECTIONS
from security_coach.promptlib.tool_names import (
    CANONICAL_PHASE5,
    CANONICAL_PHASE6,
    CANONICAL_PHASE7,
    CANONICAL_REPORT,
    CANONICAL_STATUS,
    tool_strategy_block,
)


def build_report_coach(ctx: PromptContext | None = None, **kwargs: str) -> str:
    ctx = ctx or PromptContext(**{k: v for k, v in kwargs.items() if k in PromptContext.__dataclass_fields__})
    style = optional(ctx.report_style, "technical")
    body = f"""
## Context
{ctx.label("assessment_id", ctx.assessment_id)}
Report style: {style}

## Allowed styles
executive | technical | developer | remediation | risk | verification | coverage

## Workflow
1. `security_coach_get_status` + `get_findings` / export / `generate_report`
2. Pull risk / coverage / verification slices only as needed for the style
3. Compose the report from tool JSON/markdown only
4. Do not invent findings. Cite assessment_id.

CLI: `security-coach report`, `security-coach export --format json|markdown`
""".strip()
    return compose_prompt(
        prompt_id="report_coach",
        workflow_title="Report Coach",
        body=body,
        tool_block=tool_strategy_block(
            CANONICAL_STATUS, CANONICAL_REPORT, CANONICAL_PHASE5, CANONICAL_PHASE6, CANONICAL_PHASE7
        ),
        cli_block=CLI_TREE,
        output_contract=REPORT_SECTIONS,
    )
