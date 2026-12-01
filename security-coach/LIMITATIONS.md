# Limitations

Security Coach is a **defensive assessment toolkit**, not a full human penetration-test replacement.

## What “Secured” means

**Secured (assessment)** = every catalog row in the 206 is **Pass** or justified **N/A** for this run — from automated probes and/or Manual submits with evidence. Exposed as `meta.secured.badge`.

That is a strong checklist completion signal. It is **not**:

- a lifetime guarantee the site cannot be attacked
- proof that unmapped WSTG depth was fully exercised by a probe alone
- a substitute for continuous monitoring after the next deploy

Fail/Blocked/Manual → **fix guidance** → re-verify / submit until badge is Secured.

## Automation coverage (honest)

| Layer | Count | Behavior |
|-------|-------|----------|
| Probe plugins | **71** | Live HTTP/TLS (+ gated auth/API/browser/injection) |
| Control automation (honesty) | **25 AUTOMATED / 45 PARTIAL / 134 MANUAL / 2 UNSUPPORTED** | From control intelligence + feasibility baseline; refresh via `security-coach coverage --json` |

Do **not** collapse theoretical feasibility, implemented probes, automation classification, and validated assessment coverage into one percentage (Phase 25 `metric_axes`).

`has_automation` / AUTOMATED means ≥1 DIRECT mapping can produce control-specific evidence — **not** a complete WSTG case.

## Auth / session / authz / API / browser modules

- Require explicit authorization / attestation and operator-supplied test identities where gated.
- Without the gate → **Blocked** (never silent Pass).
- Lockout probe needs `--allow-lockout-probe` and is capped at **2** failed logins on the **test** username only.
- Credentials stay in-memory; findings store flags/statuses, not passwords.
- Prefer non-production targets for authz IDOR/vertical checks.
- Browser/Playwright paths are opt-in (`--allow-browser` / `[browser]` extra); live lab needs operator authorization.

## Workspace isolation

Remediation workspaces use a **UUID-jailed directory copy** with symlink-escape rejection. This is **not** an OS sandbox, container, or network policy. Isolated apply ≠ FIXED / live verified.

## Not automated in this release

- Default-credential spraying, MFA/SAML/passkey deep tests
- Exploit payloads, destructive injection fuzzing, DoS
- Claiming 206/206 automated
- **Full SAST** — static repo mode uses bounded heuristics/rules, not a commercial analyzer depth
- Cross-file/interprocedural taint and ORM/DSL SQL builders beyond AST heuristics

## Verification (not continuous monitoring)

`security-coach verify`, regressions, and MCP verify tools run **when you invoke them** (or via callable scheduler hooks). There is **no** built-in daemon watching production 24/7. After a deploy, you still need to trigger a new assessment or verify pass yourself.

Persistence uses SQLite **schema v10**. Older DB files are upgraded on use via migrations.

## Package line

- Package **0.8.1** Beta; PyPI publish / git tag / GitHub Release remain **manual** orchestrator actions.
- Live URL / authenticated / Playwright pilot scenarios are **not** claimed without an operator-authorized lab (`scripts/live_lab_harness.py`).

## Interfaces

CLI + Cursor MCP only. No web dashboard.
