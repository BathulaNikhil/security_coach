"""Shared CLI helpers extracted from the monolithic dispatcher (Phase 21)."""

from __future__ import annotations

import os
import sys
from typing import Any


def default_operator() -> str:
    return os.environ.get("USER") or os.environ.get("USERNAME") or "cli"


def print_soft_attestation_notice(attestation: dict[str, Any] | None) -> None:
    """Emit a one-line stderr notice when soft attestation is in effect."""
    if not attestation or not attestation.get("soft_attestation"):
        return
    detail = attestation.get("detail") or attestation.get("mode")
    if detail:
        print(f"attestation: {detail}", file=sys.stderr)


def map_assess_service_error(result: dict[str, Any]) -> int:
    """Map AssessmentService assess_url failures to historical CLI exit codes."""
    err = str(result.get("error") or "")
    if err in {"authorization_required"}:
        return 2
    if err in {"scope_denied"}:
        return 2
    if err in {"invalid_config", "invalid_mode", "invalid_profile"}:
        return 2
    return 1
