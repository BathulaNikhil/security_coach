"""Evidence and status policy — PASS/N/A never silent; mapping confidence aware."""

from __future__ import annotations

from typing import Any

from .catalog import load_check_map
from .models import Finding, Status

_PASS_OK = Status.PASS
_NA_OK = Status.NA
_NEVER_PASS = frozenset(
    {Status.BLOCKED.value, Status.ERROR.value, Status.MANUAL.value}
)


def finding_has_evidence(finding: Finding) -> bool:
    if finding.evidence:
        return True
    if (finding.detail or "").strip():
        return True
    return bool((finding.affected or "").strip())


def mapping_confidence_for(check_id: str) -> str:
    raw = load_check_map()
    checks = raw.get("checks") if isinstance(raw, dict) else {}
    if not isinstance(checks, dict):
        return "PARTIAL"
    meta = checks.get(check_id) or {}
    return str(meta.get("confidence") or "PARTIAL").upper()


def pass_eligibility_for(check_id: str) -> str:
    raw = load_check_map()
    checks = raw.get("checks") if isinstance(raw, dict) else {}
    if not isinstance(checks, dict):
        return "requires_manual_confirmation"
    meta = checks.get(check_id) or {}
    return str(meta.get("pass_eligibility") or "requires_manual_confirmation")


def catalog_row_may_auto_pass(check_ids: list[str]) -> bool:
    """True only if at least one mapped probe is DIRECT."""
    return any(mapping_confidence_for(cid) == "DIRECT" for cid in check_ids)


def _evidence_collected_at(finding: Finding) -> str | None:
    ev = finding.evidence or {}
    if not isinstance(ev, dict):
        return None
    if ev.get("collected_at"):
        return str(ev.get("collected_at"))
    ms = ev.get("manual_submission") if isinstance(ev.get("manual_submission"), dict) else {}
    if ms.get("at"):
        return str(ms.get("at"))
    if ev.get("freshness") == "stale":
        return "1970-01-01T00:00:00+00:00"
    return None


def validate_finding_status(finding: Finding) -> list[str]:
    """Return policy violations (empty = ok)."""
    errors: list[str] = []
    if finding.status == _PASS_OK and not finding_has_evidence(finding):
        errors.append(f"{finding.check_id}: PASS requires evidence or detail")
    if finding.status == _PASS_OK:
        conf = mapping_confidence_for(finding.check_id)
        if conf == "UNSUPPORTED":
            errors.append(f"{finding.check_id}: UNSUPPORTED mapping cannot be PASS")
        # Control-level / manual Pass gates (probe rows may still record Pass as signals)
        is_manual = str(finding.check_id).startswith("manual.")
        if is_manual and conf == "INDIRECT":
            errors.append(f"{finding.check_id}: INDIRECT mapping cannot independently PASS")
        if is_manual:
            try:
                from .core.control_evaluator import evidence_is_stale

                if evidence_is_stale(_evidence_collected_at(finding)):
                    errors.append(
                        f"{finding.check_id}: stale evidence cannot establish current PASS"
                    )
            except Exception:  # pragma: no cover
                pass
    if finding.status == _NA_OK:
        ev = finding.evidence or {}
        justification = (
            ev.get("na_justification")
            or ev.get("justification")
            or ev.get("applicability")
            or (finding.detail or "").strip()
        )
        reviewer = ev.get("reviewer") or ev.get("submitted_by") or ev.get("by")
        if not justification:
            errors.append(f"{finding.check_id}: N/A requires justification")
        ms = ev.get("manual_submission") if isinstance(ev.get("manual_submission"), dict) else {}
        # Automated applicability (engine-emitted N/A) may omit human reviewer.
        automated = bool(ev.get("automated_applicability"))
        if not reviewer and not (ms or {}).get("by") and not automated:
            errors.append(f"{finding.check_id}: N/A requires reviewer identity")
    return errors


def status_counts_as_closed(status: Status | str) -> bool:
    value = status.value if isinstance(status, Status) else str(status)
    return value in (Status.PASS.value, Status.NA.value)


def status_counts_as_pass_evidence(status: Status | str) -> bool:
    """BLOCKED/ERROR/MANUAL never count as Pass."""
    value = status.value if isinstance(status, Status) else str(status)
    if value in _NEVER_PASS:
        return False
    return value == Status.PASS.value


def summarize_policy(findings: list[Finding]) -> dict[str, Any]:
    violations: list[str] = []
    for f in findings:
        violations.extend(validate_finding_status(f))
    return {
        "ok": not violations,
        "violation_count": len(violations),
        "violations": violations[:50],
    }
