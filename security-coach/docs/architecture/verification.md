# Continuous verification (Phase 7)

Orchestrates **existing** dynamic/static engines to validate remediations. Does not scan independently, execute repo code, or invent Pass.

## Pipeline

```
Historical assessment → plan → fresh engine run → match (fingerprint/locus) →
evidence decision → lifecycle update → history → optional regressions
```

## Decisions

| Decision | Meaning |
|----------|---------|
| FIXED | Check ran; weakness not observed (or fresh Pass/N/A) |
| STILL_PRESENT | Equivalent Fail still present |
| REGRESSION | Previously Pass/fixed now Fail |
| PARTIALLY_FIXED | Still Fail; severity changed |
| INCONCLUSIVE | Manual/ambiguous |
| NOT_REASSESSED | Check did **not** run — missing ≠ fixed |
| BLOCKED | Engine/check could not complete |

## Lifecycle

`OPEN → IN_REMEDIATION → READY_FOR_VERIFICATION → VERIFICATION_PENDING → PASSED|FAILED|BLOCKED` (+ `REOPENED`, `ACCEPTED_RISK` with justification).

## Scheduling

`verification/scheduler.py` is a **callable job interface** (concurrency gate, idempotent replay, no auth retries). Not an always-on daemon.

## CLI / MCP

```bash
security-coach verify <assessment-id>
security-coach verify plan <finding-id> --assessment <id>
security-coach verify regressions <assessment-id>
```

MCP: `security_coach_verify_assessment`, `security_coach_verify_finding`, `security_coach_get_verification_*`, `security_coach_get_regressions`.
