"""Process-wide concurrency gates (no FastAPI dependency — safe for probes/CLI/MCP)."""

from __future__ import annotations

import os
import threading


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(1, int(raw))
    except ValueError:
        return default


class ConcurrencyGate:
    def __init__(self, limit: int) -> None:
        self._limit = max(1, limit)
        self._sem = threading.BoundedSemaphore(self._limit)
        self._lock = threading.Lock()

    def resize(self, limit: int) -> None:
        with self._lock:
            self._limit = max(1, limit)
            self._sem = threading.BoundedSemaphore(self._limit)

    def acquire(self, timeout: float = 30.0) -> bool:
        return self._sem.acquire(timeout=timeout)

    def release(self) -> None:
        try:
            self._sem.release()
        except ValueError:
            pass


_probe_gate = ConcurrencyGate(_int_env("SECURITY_COACH_MAX_CONCURRENT_PROBES", 8))
_assessment_gate = ConcurrencyGate(_int_env("SECURITY_COACH_MAX_CONCURRENT_ASSESSMENTS", 4))


def reset_concurrency_gates() -> None:
    global _probe_gate, _assessment_gate
    _probe_gate = ConcurrencyGate(_int_env("SECURITY_COACH_MAX_CONCURRENT_PROBES", 8))
    _assessment_gate = ConcurrencyGate(_int_env("SECURITY_COACH_MAX_CONCURRENT_ASSESSMENTS", 4))


def acquire_probe_slot(timeout: float = 30.0) -> bool:
    return _probe_gate.acquire(timeout=timeout)


def release_probe_slot() -> None:
    _probe_gate.release()


def acquire_assessment_slot(timeout: float = 30.0) -> bool:
    return _assessment_gate.acquire(timeout=timeout)


def release_assessment_slot() -> None:
    _assessment_gate.release()
