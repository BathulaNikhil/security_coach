"""Authorization / confirmation attestation resolution (Phase 21).

Defaults must not silently imply the operator granted permission unless an
explicit soft-attestation policy applies:

- **CLI omit** → soft attestation (operator invoked the command); document clearly.
- **MCP/service omit** → denied, unless ``SECURITY_COACH_LEGACY_SOFT_ATTESTATION=1``.
- **Explicit true/false** → always honored.
"""

from __future__ import annotations

import os
from typing import Any, Literal

LEGACY_SOFT_ATTESTATION_ENV = "SECURITY_COACH_LEGACY_SOFT_ATTESTATION"

Surface = Literal["cli", "mcp", "service"]


def legacy_soft_attestation_enabled() -> bool:
    return os.environ.get(LEGACY_SOFT_ATTESTATION_ENV, "").strip().lower() in (
        "1",
        "true",
        "yes",
    )


def resolve_authorization_confirmed(
    value: bool | None,
    *,
    surface: Surface,
    operation: str = "operation",
) -> tuple[bool, dict[str, Any]]:
    """Return (confirmed, attestation_meta)."""
    if value is True:
        return True, {
            "mode": "explicit_confirmed",
            "surface": surface,
            "operation": operation,
            "soft_attestation": False,
        }
    if value is False:
        return False, {
            "mode": "explicit_denied",
            "surface": surface,
            "operation": operation,
            "soft_attestation": False,
        }

    # Omitted / None
    if surface == "cli":
        return True, {
            "mode": "cli_soft_attestation",
            "surface": surface,
            "operation": operation,
            "soft_attestation": True,
            "detail": (
                "CLI invocation without --authorization-confirmed/--no-authorization-confirmed "
                "is treated as operator soft-attestation. Pass --no-authorization-confirmed to refuse."
            ),
        }

    if legacy_soft_attestation_enabled():
        return True, {
            "mode": "legacy_soft_attestation",
            "surface": surface,
            "operation": operation,
            "soft_attestation": True,
            "deprecated": True,
            "env": LEGACY_SOFT_ATTESTATION_ENV,
            "detail": (
                f"{LEGACY_SOFT_ATTESTATION_ENV}=1: omitted authorization_confirmed treated as true. "
                "Set the flag explicitly; this legacy mode will be removed in a future release."
            ),
        }

    return False, {
        "mode": "omitted_denied",
        "surface": surface,
        "operation": operation,
        "soft_attestation": False,
        "detail": (
            f"Set authorization_confirmed=true for {operation} "
            f"(or enable {LEGACY_SOFT_ATTESTATION_ENV}=1 for temporary soft-attestation)."
        ),
    }


def attach_attestation(payload: dict[str, Any], attestation: dict[str, Any]) -> dict[str, Any]:
    """Copy payload and attach attestation metadata (non-secret)."""
    out = dict(payload)
    out["attestation"] = attestation
    if attestation.get("soft_attestation"):
        warnings = list(out.get("warnings") or [])
        note = attestation.get("detail") or attestation.get("mode")
        if note and note not in warnings:
            warnings.append(str(note))
        out["warnings"] = warnings
    return out
