"""Remediation Coach — root cause → secure pattern → verify."""

from __future__ import annotations

from security_coach.promptlib.base import PromptContext, compose_prompt
from security_coach.promptlib.cli_commands import CLI_TREE
from security_coach.promptlib.contracts import STANDARD_SECTIONS
from security_coach.promptlib.tool_names import (
    CANONICAL_PHASE5,
    CANONICAL_PHASE6,
    CANONICAL_STATUS,
    tool_strategy_block,
)


def build_remediation_coach(ctx: PromptContext | None = None, **kwargs: str) -> str:
    ctx = ctx or PromptContext(**{k: v for k, v in kwargs.items() if k in PromptContext.__dataclass_fields__})
    body = f"""
## Context
{ctx.label("assessment_id", ctx.assessment_id)}
{ctx.label("finding_id / check_id", ctx.finding_id or ctx.check_id)}
{ctx.label("stack", ctx.stack)}

## Deliver
Using tools first (`get_finding`, `get_evidence`, `get_remediation`, `get_manual_procedure`,
`explain_finding`, risk/priority tools when useful), produce:
- Root cause
- Affected component
- Vulnerable pattern (describe; do not provide exploit payloads)
- Secure replacement pattern
- Stack-specific implementation guidance for: {ctx.stack or "Unknown stack — ask or detect_stack_tool / assess-repo meta"}
- Configuration recommendations
- Migration considerations
- Regression risks
- Unit/integration test suggestions (defensive)
- Verification procedure + expected Pass evidence (`get_control_evidence_policy`, `get_verification_steps`)

Never disable security controls to greenwash tests.
""".strip()
    return compose_prompt(
        prompt_id="remediation_coach",
        workflow_title="Remediation Coach",
        body=body,
        tool_block=tool_strategy_block(CANONICAL_STATUS, CANONICAL_PHASE5, CANONICAL_PHASE6),
        cli_block=CLI_TREE,
        output_contract=STANDARD_SECTIONS,
    )
