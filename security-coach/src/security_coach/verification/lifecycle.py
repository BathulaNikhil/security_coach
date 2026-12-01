"""Finding verification lifecycle states and transitions (Phase 7)."""

from __future__ import annotations

from typing import Any

OPEN = "OPEN"
IN_REMEDIATION = "IN_REMEDIATION"
READY_FOR_VERIFICATION = "READY_FOR_VERIFICATION"
VERIFICATION_PENDING = "VERIFICATION_PENDING"
VERIFICATION_PASSED = "VERIFICATION_PASSED"
VERIFICATION_FAILED = "VERIFICATION_FAILED"
VERIFICATION_BLOCKED = "VERIFICATION_BLOCKED"
REOPENED = "REOPENED"
ACCEPTED_RISK = "ACCEPTED_RISK"

ALL_STATES = frozenset(
    {
        OPEN,
        IN_REMEDIATION,
        READY_FOR_VERIFICATION,
        VERIFICATION_PENDING,
        VERIFICATION_PASSED,
        VERIFICATION_FAILED,
        VERIFICATION_BLOCKED,
        REOPENED,
        ACCEPTED_RISK,
    }
)

# Compatible with models.Status: Fail/Manual/Blocked/Error map to OPEN-ish
_TRANSITIONS: dict[str, frozenset[str]] = {
    OPEN: frozenset(
        {IN_REMEDIATION, READY_FOR_VERIFICATION, VERIFICATION_PENDING, ACCEPTED_RISK}
    ),
    IN_REMEDIATION: frozenset({READY_FOR_VERIFICATION, OPEN, ACCEPTED_RISK}),
    READY_FOR_VERIFICATION: frozenset({VERIFICATION_PENDING, IN_REMEDIATION, OPEN}),
    VERIFICATION_PENDING: frozenset(
        {VERIFICATION_PASSED, VERIFICATION_FAILED, VERIFICATION_BLOCKED, OPEN}
    ),
    VERIFICATION_PASSED: frozenset({REOPENED, READY_FOR_VERIFICATION, ACCEPTED_RISK}),
    VERIFICATION_FAILED: frozenset(
        {IN_REMEDIATION, READY_FOR_VERIFICATION, VERIFICATION_PENDING, ACCEPTED_RISK}
    ),
    VERIFICATION_BLOCKED: frozenset(
        {READY_FOR_VERIFICATION, VERIFICATION_PENDING, OPEN, IN_REMEDIATION}
    ),
    REOPENED: frozenset(
        {IN_REMEDIATION, READY_FOR_VERIFICATION, VERIFICATION_PENDING, ACCEPTED_RISK}
    ),
    ACCEPTED_RISK: frozenset({OPEN, REOPENED, READY_FOR_VERIFICATION}),
}


def initial_state_for_finding(*, status: str, existing: str | None = None) -> str:
    if existing and existing in ALL_STATES:
        return existing
    s = (status or "").lower()
    if s in ("pass",):
        return VERIFICATION_PASSED
    if s in ("n/a", "na"):
        return OPEN
    return OPEN


def can_transition(from_state: str, to_state: str) -> bool:
    if from_state not in ALL_STATES or to_state not in ALL_STATES:
        return False
    if from_state == to_state:
        return True
    return to_state in _TRANSITIONS.get(from_state, frozenset())


def transition(
    from_state: str,
    to_state: str,
    *,
    justification: str = "",
    reviewer: str = "",
) -> dict[str, Any]:
    if to_state == ACCEPTED_RISK:
        if not (justification or "").strip():
            return {
                "ok": False,
                "error": "accepted_risk_requires_justification",
            }
        if not (reviewer or "").strip():
            return {
                "ok": False,
                "error": "accepted_risk_requires_reviewer",
            }
    if not can_transition(from_state, to_state):
        return {
            "ok": False,
            "error": "invalid_transition",
            "from": from_state,
            "to": to_state,
            "allowed": sorted(_TRANSITIONS.get(from_state, frozenset())),
        }
    return {
        "ok": True,
        "from": from_state,
        "to": to_state,
        "justification": justification or None,
        "reviewer": reviewer or None,
    }


def decision_to_state(decision: str, *, prior_state: str) -> str:
    """Map evidence-comparison decision → lifecycle state."""
    d = (decision or "").upper()
    if d == "FIXED":
        return VERIFICATION_PASSED
    if d in ("STILL_PRESENT", "PARTIALLY_FIXED"):
        return VERIFICATION_FAILED
    if d == "REGRESSION":
        return REOPENED
    if d == "BLOCKED":
        return VERIFICATION_BLOCKED
    if d in ("INCONCLUSIVE", "NOT_REASSESSED"):
        return prior_state if prior_state in ALL_STATES else VERIFICATION_BLOCKED
    return VERIFICATION_FAILED
