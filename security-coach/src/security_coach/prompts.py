"""Legacy prompt module — re-exports Prompt Library builders (compat shim).

Prefer ``security_coach.promptlib`` for new code.
"""

from __future__ import annotations

from security_coach.promptlib import harden_finding, next_gap
from security_coach.promptlib.assessment_coach import build_run_206_assessment

# Back-compat alias used by older imports / docs examples
run_206_assessment = build_run_206_assessment

__all__ = ["harden_finding", "next_gap", "run_206_assessment", "build_run_206_assessment"]
