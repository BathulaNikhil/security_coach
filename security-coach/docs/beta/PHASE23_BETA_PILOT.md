# Phase 23 — Controlled Beta Pilot & Product Validation

## Purpose

Run a **controlled Beta** of Security Coach **0.8.0** with authorized operators only. This document is the pilot plan — **not** an automatic publish/deploy.

## Supported environments

| Item | Requirement |
|------|-------------|
| OS | Windows 10+, macOS 12+, Linux (glibc) |
| Python | **3.10–3.12** (3.11 recommended) |
| Install | `pip install -e .` or wheel from local `python -m build` |
| Optional | `pip install -e ".[browser]"` + Playwright Chromium for browser probes |
| Persistence | Local SQLite (SCHEMA **v10**); path via `SECURITY_COACH_DB` |
| Network | Only targets the operator **owns/maintains**; metadata SSRF always blocked |

## Prerequisites

1. Read `README.md`, `SECURITY.md`, Phase 21–22 docs.
2. Copy `examples/config.example.env` — **no secrets** in env files.
3. Confirm authorization for every live URL (use `--authorization-confirmed` / MCP `authorization_confirmed=true`).
4. Prefer fixtures/`examples/demo_apps` before any live lab.

## Product limitations (must brief pilots)

- Honesty baseline **25 AUTOMATED / 45 PARTIAL / 134 MANUAL / 2 UNSUPPORTED** — not 206 fully automated.
- Workspaces = **directory copies**, not OS sandboxes.
- Isolated apply ≠ live FIXED / deployed.
- MCP omit of `authorization_confirmed` **denies** (unless legacy soft-attestation env).
- CLI omit = soft-attestation (operator invoked CLI) — documented in Phase 21.

## Deployment plan (manual)

1. Tag/build **only after** human release approval (out of scope for this agent).
2. Pilot cohort: ≤10 operators with written target authorization.
3. Install from sdist/wheel or editable checkout; run `security-coach doctor`.
4. Execute scenarios in `TEST_SCENARIOS.md`.
5. Collect feedback via `security-coach beta feedback` (local only).
6. Escalate with `security-coach beta support-bundle` (redacted).
7. Exit criteria: see `ACCEPTANCE_CHECKLIST.md`.

## Related artifacts

- `TEST_SCENARIOS.md` — reproducible scenarios  
- `ACCEPTANCE_CHECKLIST.md` — Beta gate  
- `KNOWN_ISSUES.md` — register  
- `ROLLBACK.md` — recovery  
- `BACKLOG_0.8.1.md` — prioritized fixes  
- `examples/demo_apps/` — authorized vuln/secure pairs  
