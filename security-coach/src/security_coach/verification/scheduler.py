"""Verification job interface for external schedulers (Phase 7).

No always-on background service. Callers (CLI/MCP/cron) invoke run_job.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable
from uuid import uuid4

from security_coach.limits import ConcurrencyGate

_JOBS: dict[str, dict[str, Any]] = {}
_gate = ConcurrencyGate(limit=2)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_job(
    *,
    kind: str,
    assessment_id: str,
    finding_id: str | None = None,
    trigger: str = "manual",
) -> dict[str, Any]:
    job_id = str(uuid4())
    job = {
        "job_id": job_id,
        "kind": kind,
        "assessment_id": assessment_id,
        "finding_id": finding_id,
        "trigger": trigger,
        "status": "queued",
        "created_at": _now(),
        "started_at": None,
        "finished_at": None,
        "attempts": 0,
        "error": None,
        "result_ref": None,
        "cancelled": False,
    }
    _JOBS[job_id] = job
    return dict(job)


def get_job(job_id: str) -> dict[str, Any] | None:
    j = _JOBS.get(job_id)
    return dict(j) if j else None


def cancel_job(job_id: str) -> dict[str, Any]:
    j = _JOBS.get(job_id)
    if not j:
        return {"ok": False, "error": "not_found"}
    if j["status"] in ("succeeded", "failed"):
        return {"ok": False, "error": "already_finished", "job": dict(j)}
    j["cancelled"] = True
    j["status"] = "cancelled"
    j["finished_at"] = _now()
    return {"ok": True, "job": dict(j)}


def run_job(
    job_id: str,
    runner: Callable[[dict[str, Any]], dict[str, Any]],
    *,
    retry_transient: bool = True,
    max_attempts: int = 2,
) -> dict[str, Any]:
    """
    Idempotent-ish: re-entry on succeeded returns cached result_ref.
    Does not retry authorization failures.
    """
    j = _JOBS.get(job_id)
    if not j:
        return {"ok": False, "error": "not_found"}
    if j["status"] == "succeeded" and j.get("result_ref"):
        return {"ok": True, "job": dict(j), "idempotent_replay": True}
    if j.get("cancelled"):
        return {"ok": False, "error": "cancelled", "job": dict(j)}

    if not _gate.acquire(timeout=5.0):
        j["status"] = "blocked"
        j["error"] = "concurrency_limit"
        return {"ok": False, "error": "concurrency_limit", "job": dict(j)}

    try:
        j["status"] = "running"
        j["started_at"] = j["started_at"] or _now()
        while j["attempts"] < max_attempts:
            if j.get("cancelled"):
                j["status"] = "cancelled"
                j["finished_at"] = _now()
                return {"ok": False, "error": "cancelled", "job": dict(j)}
            j["attempts"] += 1
            try:
                result = runner(j)
            except Exception as exc:  # noqa: BLE001
                msg = str(exc)
                j["error"] = msg[:400]
                if "authorization" in msg.lower() or "authorization_required" in msg.lower():
                    j["status"] = "failed"
                    j["finished_at"] = _now()
                    return {"ok": False, "error": "authorization_failed", "job": dict(j)}
                if not retry_transient or j["attempts"] >= max_attempts:
                    j["status"] = "failed"
                    j["finished_at"] = _now()
                    return {"ok": False, "error": "job_failed", "job": dict(j)}
                continue
            j["result_ref"] = result.get("verification_id") or result.get("id")
            j["status"] = "succeeded" if result.get("ok", True) else "failed"
            j["finished_at"] = _now()
            if not result.get("ok", True):
                j["error"] = str(result.get("error") or result.get("detail") or "")[:400]
            return {"ok": bool(result.get("ok", True)), "job": dict(j), "result": result}
        j["status"] = "failed"
        j["finished_at"] = _now()
        return {"ok": False, "error": "max_attempts", "job": dict(j)}
    finally:
        _gate.release()
