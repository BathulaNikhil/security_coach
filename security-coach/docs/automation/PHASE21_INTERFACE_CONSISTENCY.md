# Phase 21 — Interface Consistency & Architecture Cleanup

## Goals

- Single attestation policy across CLI, MCP, and `AssessmentService`
- Defaults never silently imply permission on MCP/service surfaces
- CLI assess routes through `AssessmentService` (shared persistence/errors)
- Comparison uses one shared implementation (rich + legacy status-delta)
- Incremental extraction of reusable helpers from oversized modules

## Authorization / soft attestation

| Surface | Omitted `authorization_confirmed` | Explicit |
|---------|-----------------------------------|----------|
| **CLI** | Soft attestation (`cli_soft_attestation`) — operator invoked the command; notice on stderr | Honored |
| **MCP / service** | **Denied** unless `SECURITY_COACH_LEGACY_SOFT_ATTESTATION=1` | Honored |

Destructive confirms remain fail-closed: `confirm_apply`, `confirm_cleanup`, patch `approve` default **false**.

Legacy env `SECURITY_COACH_LEGACY_SOFT_ATTESTATION=1` restores pre-Phase-21 MCP soft-true when the flag is omitted (deprecated; emits warning in `attestation` / `warnings`).

## Comparison

`core.comparison.build_unified_comparison` powers:

- CLI `compare` (via `AssessmentService.compare`)
- MCP `security_coach_compare_assessments`
- `manual_submit.compare_assessments` (legacy import path)

Payload includes legacy `changed` / `risk_delta` **and** rich `comparison` / `summary`.

## Extracted helpers

- `security_coach.attestation` — resolution + attach
- `security_coach.cli_support` — operator default, exit-code map, soft-attestation notice
- `security_coach.mcp.attestation_defaults` — MCP documentation of omit semantics

Full CLI/MCP module splits remain deferred debt.
