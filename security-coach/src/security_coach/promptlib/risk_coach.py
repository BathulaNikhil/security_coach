"""Risk Coach — risk-v1 intelligence without conflating severity/confidence/score."""

from __future__ import annotations

from security_coach.promptlib.base import PromptContext, compose_prompt
from security_coach.promptlib.cli_commands import CLI_TREE
from security_coach.promptlib.contracts import STANDARD_SECTIONS
from security_coach.promptlib.tool_names import CANONICAL_PHASE6, CANONICAL_STATUS, tool_strategy_block


def build_risk_coach(ctx: PromptContext | None = None, **kwargs: str) -> str:
    ctx = ctx or PromptContext(**{k: v for k, v in kwargs.items() if k in PromptContext.__dataclass_fields__})
    body = f"""
## Context
{ctx.label("assessment_id", ctx.assessment_id)}
{ctx.label("finding_id", ctx.finding_id or ctx.check_id)}

## Keep distinct
- Severity (finding severity field)
- Confidence (evidence / finding confidence)
- Risk score (risk-v1 model)

## Workflow
1. `security_coach_get_risk_overview`
2. For a finding: `get_finding_risk`, `get_finding_confidence`, `explain_risk_score`
3. Correlations / duplicates / attack_paths / remediation_priorities as relevant
4. Optional: `compare_risk_snapshots` between assessments
5. Explain business impact cautiously; label inferences

Never invent risk numbers. Model id should come from tools (risk-v1).
""".strip()
    return compose_prompt(
        prompt_id="risk_coach",
        workflow_title="Risk Coach",
        body=body,
        tool_block=tool_strategy_block(CANONICAL_STATUS, CANONICAL_PHASE6),
        cli_block=CLI_TREE,
        output_contract=STANDARD_SECTIONS,
    )
