"""MCP attestation parameter defaults (Phase 21).

MCP tools default ``authorization_confirmed`` to ``None`` (omitted). Resolution:

- explicit True/False → honored
- omitted + ``SECURITY_COACH_LEGACY_SOFT_ATTESTATION=1`` → soft True (deprecated)
- omitted otherwise → False (does not imply permission)
"""

from __future__ import annotations

# Re-export for tool authors / docs
from security_coach.attestation import (  # noqa: F401
    LEGACY_SOFT_ATTESTATION_ENV,
    attach_attestation,
    resolve_authorization_confirmed,
)

# Sentinel default for MCP tool signatures — omit ≠ grant.
AUTHORIZATION_CONFIRMED_DEFAULT: bool | None = None
