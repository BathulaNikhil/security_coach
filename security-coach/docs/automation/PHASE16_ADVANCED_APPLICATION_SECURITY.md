# Phase 16 — Deep Injection & Business-Logic Security

**Status:** COMPLETE_WITH_LIMITATIONS  
**Package:** 0.8.0

## Honesty (measured)

| Level | Count |
|---|---:|
| AUTOMATED | 25 |
| PARTIAL | **38** |
| MANUAL | **141** |
| UNSUPPORTED | 2 |

Probes: **60**.

## Architecture

```
OpenAPI / config inputs → discovery → bounded scenarios
→ safety-aware transport → behavioral comparison → evidence → check-map
```

Reuses Phase 13–15 transport, auth gates, OpenAPI inventory, write authorization, and verification lifecycle.

## Injection (safe indicators)

| Probe | Role |
|---|---|
| `inj.input_discovery` | Inventory inputs (not injectability) |
| `inj.sql_indicator` | Quote probe + SQL error signatures |
| `inj.nosql_indicator` | `$gt`-like JSON property handling |
| `inj.path_traversal_safe` | Synthetic fixture containment |

Static: corrected SQL→`INJT-04`, command→`INJT-11`, path→`checklist.22`, SSRF→`INJT-18`; added `static.python.ssti`→`INJT-17`.

**Demotions (mapping correction):** `INJT-05`, `INJT-12` → MANUAL (were falsely PARTIAL via wrong static maps).

## Business logic (policy-driven)

| Probe | Requires |
|---|---|
| `busl.workflow_transition` | `business_logic.workflow` + write gates |
| `busl.transaction_integrity` | transaction policy (no real payments) |
| `busl.replay_idempotency` | replay policy (≤2 requests) |
| `busl.multistep_ownership` | ownership create/modify/cleanup |

Missing policy → MANUAL. Missing write authorization → BLOCKED.

## CLI / MCP

- `security-coach inject discover <openapi>`
- `security-coach busl policy <json>`
- MCP: `security_coach_discover_inputs`

## Limitations

- No generic payload fuzzer; no UNION/time/stacked/blind SQLi; no RCE/SSTI execution proof.
- No GraphQL-specific engine.
- Business rules never inferred — unconfigured transitions stay MANUAL.
- Single-scenario dynamic indicators; static taint remains heuristic.
