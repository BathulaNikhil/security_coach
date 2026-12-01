# Phase 18 — Deep Scenario Verification Replay

**Status:** see final report in session  
**Package:** 0.8.0

## Honesty (measured after Phase 18)

| Level | Count |
|---|---:|
| AUTOMATED | 25 (unchanged) |
| PARTIAL | **45** (+3: CLNT-09, CLNT-18, WASM-01) |
| MANUAL | **134** |
| UNSUPPORTED | 2 |

Probes: **71** (+3 browser artifact probes). Schema: **v8** (`scenario_replays`).

## Architecture

Extends the **existing Phase 7 verification lifecycle** — no parallel engine.

```
Discover → Assess → Record Scenario → Replay → Compare Evidence → Classify Change → Report
```

Scenarios are derived from Phase 16 (`inj.*`, `busl.*`) and Phase 17 (`browser.*`) finding evidence plus sanitized assessment `meta.auth_config` (never secrets).

Replay history lives in `assessment.meta.scenario_replay_history` (capped) and optionally SQLite `scenario_replays` (migration v8).

## Replay eligibility

| Status | Meaning |
|---|---|
| `REPLAYABLE` | Gates satisfied |
| `REPLAYABLE_WITH_CONFIGURATION` | Needs `--allow-browser` / API probes |
| `MANUAL_ONLY` | Not auto-replayable |
| `BLOCKED` | Missing policy / write auth / test env |
| `EXPIRED` | Authorization expired |
| `UNSUPPORTED` | Engine unsupported |

Blocked / failed / missing replays are **recorded** and never treated as successful verification.

## Comparison outcomes (≠ PASS/FAIL)

| Outcome | Meaning |
|---|---|
| `UNCHANGED` | Materially equivalent security behavior |
| `FIXED` | Prior FAIL → comparable PASS only |
| `REGRESSED` | Prior PASS → FAIL |
| `CHANGED` | Behavior changed; security meaning unclear |
| `INCONCLUSIVE` | Insufficient / blocked / contradictory |
| `NOT_COMPARABLE` | Identity / capability / eligibility mismatch |

**A missing finding, timeout, HTTP 403, unavailable browser, or N/A is never FIXED.**

Example: original FAIL, replay returns N/A because the route vanished → `INCONCLUSIVE`, not `FIXED`.

## CLI / MCP

```text
security-coach verify scenarios <assessment-id>
security-coach verify inspect <scenario-id> --assessment <id>
security-coach verify replay <scenario-id> --assessment <id> [--allow-browser]
security-coach verify compare <scenario-id> --assessment <id>
security-coach verify scenario-history <assessment-id>
```

MCP: `security_coach_list_scenarios`, `inspect`, `replay`, `compare`, `scenario_replay_history`.

## Advanced client-side coverage

| Probe | Control | Scope |
|---|---|---|
| `browser.websocket` | WSTG-CLNT-09 PARTIAL | URL/scheme discovery; cleartext `ws://` may FAIL; no message traffic |
| `browser.service_worker` | WSTG-CLNT-18 PARTIAL | register/scope/cache indicators; no unregister |
| `browser.wasm_recon` | WSTG-WASM-01 PARTIAL | URL/API discovery + metadata peek; **no WASM execution** |

WASM-02…06 remain MANUAL (static/dynamic/memory analysis not implemented).

## Safety

- Revalidate scope/authorization on every replay (does not inherit blindly).
- `credentials={}` on replay — no stored secrets.
- Optional Playwright remains optional; Chromium only if installed.
- No form submits, flood, fuzz, untrusted JS/WASM execution, or production writes without explicit gates.

## Database

Migration **v8** adds `scenario_replays` (non-destructive; preserves assessment history).
