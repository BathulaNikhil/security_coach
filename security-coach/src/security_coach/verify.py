"""Re-run failed automated checks for an existing assessment.

Phase 7: delegates to VerificationService (engines reused; evidence-aware decisions).
Legacy signature preserved for CLI/AssessmentService callers.
"""

from __future__ import annotations

from .models import Assessment
from .store import get_assessment
from .verification.service import verification_service


def verify_assessment(
    assessment_id: str,
    *,
    authorized_by: str,
    allow_private: bool = False,
    authorization_confirmed: bool = True,
) -> Assessment:
    result = verification_service.verify_assessment(
        assessment_id,
        authorized_by=authorized_by,
        authorization_confirmed=authorization_confirmed,
        allow_private=allow_private,
    )
    if not result.get("ok"):
        err = result.get("error") or "verify_failed"
        if err == "not_found":
            raise KeyError(f"assessment not found: {assessment_id}")
        if err == "authorization_required":
            raise PermissionError(result.get("detail") or err)
        raise RuntimeError(result.get("detail") or err)
    a = get_assessment(assessment_id)
    if not a:
        raise KeyError(f"assessment not found: {assessment_id}")
    return a
