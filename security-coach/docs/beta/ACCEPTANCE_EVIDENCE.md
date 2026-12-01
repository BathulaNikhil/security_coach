# Phase 24 — Acceptance evidence (0.8.0)

**Runner:** `scripts/phase24_validation_run.py`  
**Latest machine evidence:** `docs/beta/evidence/phase24_latest.json`  
**Environment:** isolated temp SQLite; **no unauthorized / external targets**

## Scenario results (agent-executed)

| ID | Result | Notes |
|----|--------|-------|
| S1 Fresh install / doctor / catalog | **PASS** | SCHEMA 10, probes 71, total 206 |
| S2 Static vuln vs secure | **PASS** | static_vuln fail=2 > safe=0; sql_vuln detects `static.python.sql_injection` (standard); secure=0 |
| S3 Live URL | **PARTIAL** | SSRF + MCP auth omit deny verified; live assess **not run** (no authorized lab) |
| S4 Authenticated | **PARTIAL** | auth-prereq readiness only; full auth assess **not run** |
| S5 OpenAPI | **PASS** | `openapi_lab.json` validate ok |
| S6 Browser | **SKIP** | No authorized live lab URL |
| S7 Remediation lifecycle | **PASS** | isolated_applied=true; **fixed=false**; **live_verified=false**; original untouched |
| S8 Persistence | **PASS** | backup + integrity ok |
| S9 MCP | **PASS** | 94 tools; 0 canonical missing |
| S10 Feedback / support | **PASS** | local-only; secrets redacted |
| X-honesty / CLI help | **PASS** | absence≠resolved; BLOCKED/ERROR≠pass |

**Counts:** PASS 9 · PARTIAL 2 · SKIP 1 · FAIL 0

## Defects found & addressed this phase

| Item | Action |
|------|--------|
| SQL demos used assignment-only f-string (FN under analyzer) | Updated `examples/demo_apps/sql_lab_*` to `execute` sink vs bound params |
| Profile=quick skips Python SQL rules | Documented KI-09; scenarios use `--profile standard` for SQL |
| Live S3/S4/S6 blocked without lab | KI-11; backlog lab pack |

## Human pilot-lead sign-off (required — do not forge)

> Agent validation **does not** constitute acceptance.

| Field | Value |
|-------|-------|
| Pilot lead name | _pending human_ |
| Date | _pending human_ |
| Decision | ☐ BETA_ACCEPTED · ☐ BETA_ACCEPTED_WITH_LIMITATIONS · ☐ BETA_BLOCKED |
| Limitations acknowledged | KI-01…KI-11; S3/S4/S6 incomplete without lab |
| Signature / confirmation | _pending human — leave blank until explicit approval_ |

After sign-off, copy decision into `ACCEPTANCE_CHECKLIST.md` and close the pilot gate.
