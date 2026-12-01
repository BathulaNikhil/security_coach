"""Coverage Coach — honest 206-control coverage explanation."""

from __future__ import annotations

from security_coach.promptlib.base import PromptContext, compose_prompt
from security_coach.promptlib.cli_commands import CLI_TREE
from security_coach.promptlib.contracts import ASSESSMENT_SECTIONS
from security_coach.promptlib.tool_names import (
    CANONICAL_CATALOG,
    CANONICAL_PHASE5,
    tool_strategy_block,
)


def build_coverage_coach(ctx: PromptContext | None = None, **kwargs: str) -> str:
    ctx = ctx or PromptContext(**{k: v for k, v in kwargs.items() if k in PromptContext.__dataclass_fields__})
    body = f"""
## Context
{ctx.label("assessment_id", ctx.assessment_id)}

## Explain from tools
- Total controls (206 = 70 checklist + 136 WSTG) via catalog/coverage tools
- Automated / partial / manual / unsupported
- Applicability and mapping confidence
- Evidence quality / policy (`get_control_evidence_policy`)
- Coverage limitations

**Never** describe mapped controls as automatically passed.
Assessed coverage ≠ security assurance.
""".strip()
    return compose_prompt(
        prompt_id="coverage_coach",
        workflow_title="Coverage Coach",
        body=body,
        tool_block=tool_strategy_block(CANONICAL_CATALOG, CANONICAL_PHASE5),
        cli_block=CLI_TREE,
        output_contract=ASSESSMENT_SECTIONS,
    )
