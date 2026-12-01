"""Assessment lifecycle phases and records."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

ENGINE_VERSION = "0.2.0"
CATALOG_VERSION = "206-v3"


class AssessmentPhase(str, Enum):
    CREATED = "CREATED"
    VALIDATING = "VALIDATING"
    RUNNING = "RUNNING"
    EVIDENCE_COLLECTION = "EVIDENCE_COLLECTION"
    EVALUATING = "EVALUATING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    PARTIALLY_COMPLETED = "PARTIALLY_COMPLETED"


_ALLOWED: dict[AssessmentPhase, frozenset[AssessmentPhase]] = {
    AssessmentPhase.CREATED: frozenset(
        {AssessmentPhase.VALIDATING, AssessmentPhase.CANCELLED, AssessmentPhase.FAILED}
    ),
    AssessmentPhase.VALIDATING: frozenset(
        {
            AssessmentPhase.RUNNING,
            AssessmentPhase.FAILED,
            AssessmentPhase.CANCELLED,
        }
    ),
    AssessmentPhase.RUNNING: frozenset(
        {
            AssessmentPhase.EVIDENCE_COLLECTION,
            AssessmentPhase.FAILED,
            AssessmentPhase.CANCELLED,
            AssessmentPhase.PARTIALLY_COMPLETED,
        }
    ),
    AssessmentPhase.EVIDENCE_COLLECTION: frozenset(
        {
            AssessmentPhase.EVALUATING,
            AssessmentPhase.FAILED,
            AssessmentPhase.PARTIALLY_COMPLETED,
        }
    ),
    AssessmentPhase.EVALUATING: frozenset(
        {
            AssessmentPhase.COMPLETED,
            AssessmentPhase.PARTIALLY_COMPLETED,
            AssessmentPhase.FAILED,
        }
    ),
    AssessmentPhase.COMPLETED: frozenset(),
    AssessmentPhase.FAILED: frozenset(),
    AssessmentPhase.CANCELLED: frozenset(),
    AssessmentPhase.PARTIALLY_COMPLETED: frozenset(
        {AssessmentPhase.RUNNING, AssessmentPhase.EVALUATING, AssessmentPhase.COMPLETED}
    ),
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class AssessmentRecord:
    id: str
    project_id: str
    mode: str  # url | repo | project
    target_metadata: dict[str, Any] = field(default_factory=dict)
    scope: dict[str, Any] = field(default_factory=dict)
    catalog_version: str = CATALOG_VERSION
    engine_version: str = ENGINE_VERSION
    started_at: str = ""
    completed_at: str | None = None
    phase: AssessmentPhase = AssessmentPhase.CREATED
    execution_summary: dict[str, Any] = field(default_factory=dict)
    result_summary: dict[str, Any] = field(default_factory=dict)
    legacy_assessment_id: str | None = None

    @staticmethod
    def create(
        *,
        project_id: str,
        mode: str,
        target_metadata: dict[str, Any] | None = None,
        scope: dict[str, Any] | None = None,
    ) -> AssessmentRecord:
        return AssessmentRecord(
            id=str(uuid4()),
            project_id=project_id,
            mode=mode,
            target_metadata=target_metadata or {},
            scope=scope or {},
            started_at=_now(),
            phase=AssessmentPhase.CREATED,
        )

    def transition(self, new_phase: AssessmentPhase, *, reason: str = "") -> None:
        allowed = _ALLOWED.get(self.phase, frozenset())
        if new_phase not in allowed and new_phase != self.phase:
            raise ValueError(f"illegal transition {self.phase.value} → {new_phase.value}")
        self.phase = new_phase
        if reason:
            self.execution_summary.setdefault("transitions", []).append(
                {"to": new_phase.value, "at": _now(), "reason": reason}
            )
        if new_phase in (
            AssessmentPhase.COMPLETED,
            AssessmentPhase.FAILED,
            AssessmentPhase.CANCELLED,
            AssessmentPhase.PARTIALLY_COMPLETED,
        ):
            self.completed_at = _now()

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["phase"] = self.phase.value
        return d

    @staticmethod
    def from_dict(data: dict[str, Any]) -> AssessmentRecord:
        phase = data.get("phase") or AssessmentPhase.CREATED.value
        return AssessmentRecord(
            id=data["id"],
            project_id=data.get("project_id") or "default",
            mode=data.get("mode") or "url",
            target_metadata=data.get("target_metadata") or {},
            scope=data.get("scope") or {},
            catalog_version=data.get("catalog_version") or CATALOG_VERSION,
            engine_version=data.get("engine_version") or ENGINE_VERSION,
            started_at=data.get("started_at") or "",
            completed_at=data.get("completed_at"),
            phase=AssessmentPhase(phase),
            execution_summary=data.get("execution_summary") or {},
            result_summary=data.get("result_summary") or {},
            legacy_assessment_id=data.get("legacy_assessment_id"),
        )
