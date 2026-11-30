"""Finding and assessment models."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4


class Status(str, Enum):
    PASS = "Pass"
    FAIL = "Fail"
    NA = "N/A"
    MANUAL = "Manual"
    BLOCKED = "Blocked"
    ERROR = "Error"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ExecutionMode(str, Enum):
    AUTOMATED = "automated"
    MANUAL = "manual"
    HYBRID = "hybrid"


SEVERITY_WEIGHT = {
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 5,
    Severity.HIGH: 10,
    Severity.CRITICAL: 15,
}


@dataclass
class Finding:
    check_id: str
    title: str
    status: Status
    severity: Severity
    evidence: dict[str, Any] = field(default_factory=dict)
    checklist_ids: list[int] = field(default_factory=list)
    wstg_ids: list[str] = field(default_factory=list)
    remediation_id: str | None = None
    detail: str = ""
    execution_mode: str = ExecutionMode.AUTOMATED.value
    affected: str = ""
    remediation: str = ""
    verification: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        d["severity"] = self.severity.value
        return d


@dataclass
class Assessment:
    id: str
    target_url: str
    authorized_by: str
    created_at: str
    findings: list[Finding] = field(default_factory=list)
    risk_score: int = 0
    stack: dict[str, Any] = field(default_factory=dict)
    meta: dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def new(target_url: str, authorized_by: str) -> Assessment:
        return Assessment(
            id=str(uuid4()),
            target_url=target_url.rstrip("/"),
            authorized_by=authorized_by,
            created_at=datetime.now(timezone.utc).isoformat(),
        )

    def compute_risk(self) -> int:
        score = 0
        for f in self.findings:
            if f.status == Status.FAIL:
                score += SEVERITY_WEIGHT.get(f.severity, 1)
        self.risk_score = score
        return score

    def to_dict(self) -> dict[str, Any]:
        def _count(status: Status) -> int:
            return sum(1 for f in self.findings if f.status == status)

        return {
            "id": self.id,
            "target_url": self.target_url,
            "authorized_by": self.authorized_by,
            "created_at": self.created_at,
            "risk_score": self.risk_score,
            "stack": self.stack,
            "meta": self.meta,
            "summary": {
                "pass": _count(Status.PASS),
                "fail": _count(Status.FAIL),
                "na": _count(Status.NA),
                "manual": _count(Status.MANUAL),
                "blocked": _count(Status.BLOCKED),
                "error": _count(Status.ERROR),
                "total": len(self.findings),
            },
            "findings": [f.to_dict() for f in self.findings],
        }
