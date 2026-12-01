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
| Probe plugins | **40** | Live HTTP/TLS (+ gated auth/API) |
| Control automation (honesty) | **24 AUTOMATED / 26 PARTIAL / 154 MANUAL / 2 UNSUPPORTED** | From `control-intelligence.json`; refresh via `security-coach coverage` |

`has_automation` / AUTOMATED means ≥1 DIRECT mapping can produce control-specific evidence — **not** a complete WSTG case.

## Auth / session / authz / API modules

- Require `--allow-authenticated` and operator-supplied test identities.
- Without the gate → **Blocked** (never silent Pass).
- Lockout probe needs `--allow-lockout-probe` and is capped at **2** failed logins on the **test** username only.
- Credentials stay in-memory; findings store flags/statuses, not passwords.
- Prefer non-production targets for authz IDOR/vertical checks.

## Not automated in this release

- Default-credential spraying, MFA/SAML/passkey deep tests
- Exploit payloads, injection fuzzing, DoS
- Browser automation (CSRF/DOM XSS deep dives)
- Claiming 206/206 automated
- **Full SAST** — static repo mode uses bounded heuristics/rules, not a commercial analyzer depth

## Phase 7 verification (not continuous monitoring)

`security-coach verify`, regressions, and MCP verify tools run **when you invoke them** (or via callable scheduler hooks). There is **no** built-in daemon watching production 24/7. After a deploy, you still need to trigger a new assessment or verify pass yourself.

Persistence uses SQLite **schema v4** (Phase 7 tables). Older DB files are upgraded on use via migrations.

## Phase 8 operations

- `security-coach config` / `doctor` — non-secret diagnostics only.
- `security-coach db backup|restore|integrity` — file-level SQLite tooling; not encrypted off-site backup.
- Package **0.8.0** Beta; PyPI publish is manual per `docs/release/RELEASE_CHECKLIST.md`.

## Interfaces

CLI + Cursor MCP only. No web dashboard.
