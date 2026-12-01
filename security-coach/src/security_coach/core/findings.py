"""Canonical finding model shared by dynamic and static engines."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any
from uuid import uuid4

from ..models import Finding, Severity, Status


def _control_ids_list(finding: Finding) -> list[str]:
    out: list[str] = []
    for c in finding.checklist_ids or []:
        out.append(f"checklist.{int(c)}")
    for w in finding.wstg_ids or []:
        out.append(f"wstg.{str(w).upper()}")
    return out


def _file_locus(finding: Finding) -> tuple[str | None, int | None, int | None]:
    ev = finding.evidence or {}
    path = ev.get("path") or ev.get("file_path") or ev.get("file")
    line_start = ev.get("line_start") or ev.get("line") or ev.get("lineno")
    line_end = ev.get("line_end") or line_start
    if not path and finding.affected:
        first = finding.affected.split(";")[0].strip()
        if ":" in first:
            maybe_path, maybe_line = first.rsplit(":", 1)
            if maybe_line.isdigit():
                path = maybe_path.strip() or path
                line_start = int(maybe_line)
                line_end = line_start

    def _as_int(v: Any) -> int | None:
        if v is None or v == "":
            return None
        try:
            return int(v)
        except (TypeError, ValueError):
            return None

    return (str(path) if path else None, _as_int(line_start), _as_int(line_end))


@dataclass
class CanonicalFinding:
    finding_id: str
    rule_id: str
    source_engine: str  # dynamic | static | manual | combined
    control_ids: list[str] = field(default_factory=list)
    severity: str = Severity.INFO.value
    confidence: str = "PARTIAL"
    title: str = ""
    description: str = ""
    status: str = Status.MANUAL.value
    evidence_ids: list[str] = field(default_factory=list)
    attack_path: dict[str, Any] = field(default_factory=dict)
    remediation_id: str | None = None
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    verification_status: str = "unverified"
    legacy_check_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_legacy_finding(
        finding: Finding,
        *,
        source_engine: str,
        confidence: str = "PARTIAL",
        attack_path: dict[str, Any] | None = None,
        finding_id: str | None = None,
        evidence_ids: list[str] | None = None,
    ) -> CanonicalFinding:
        path, line_start, line_end = _file_locus(finding)
        engine = (source_engine or "dynamic").strip().lower()
        if engine not in {"dynamic", "static", "manual", "combined", "hybrid"}:
            engine = "dynamic"
        return CanonicalFinding(
            finding_id=finding_id or str(uuid4()),
            rule_id=finding.check_id,
            source_engine=engine,
            control_ids=_control_ids_list(finding),
            severity=(
                finding.severity.value
                if isinstance(finding.severity, Severity)
                else str(finding.severity)
            ),
            confidence=str(confidence or "PARTIAL").upper(),
            title=finding.title,
            description=finding.detail or "",
            status=(
                finding.status.value
                if isinstance(finding.status, Status)
                else str(finding.status)
            ),
            evidence_ids=list(evidence_ids or []),
            attack_path=attack_path or {},
            remediation_id=finding.remediation_id or finding.check_id,
            file_path=path,
            line_start=line_start,
            line_end=line_end,
            verification_status="unverified",
            legacy_check_id=finding.check_id,
        )

    @staticmethod
    def from_dict(data: dict[str, Any]) -> CanonicalFinding:
        controls = data.get("control_ids") or []
        if isinstance(controls, dict):
            flat: list[str] = []
            for c in controls.get("checklist") or []:
                flat.append(f"checklist.{c}")
            for w in controls.get("wstg") or []:
                flat.append(f"wstg.{w}")
            controls = flat
        return CanonicalFinding(
            finding_id=str(data.get("finding_id") or uuid4()),
            rule_id=str(data.get("rule_id") or data.get("check_id") or ""),
            source_engine=str(data.get("source_engine") or "dynamic"),
            control_ids=[str(x) for x in controls],
            severity=str(data.get("severity") or Severity.INFO.value),
            confidence=str(data.get("confidence") or "PARTIAL").upper(),
            title=str(data.get("title") or ""),
            description=str(data.get("description") or ""),
            status=str(data.get("status") or data.get("legacy_status") or Status.MANUAL.value),
            evidence_ids=[str(x) for x in (data.get("evidence_ids") or [])],
            attack_path=dict(data.get("attack_path") or {}),
            remediation_id=data.get("remediation_id"),
            file_path=data.get("file_path"),
            line_start=data.get("line_start"),
            line_end=data.get("line_end"),
            verification_status=str(data.get("verification_status") or "unverified"),
            legacy_check_id=data.get("legacy_check_id") or data.get("check_id"),
        )
