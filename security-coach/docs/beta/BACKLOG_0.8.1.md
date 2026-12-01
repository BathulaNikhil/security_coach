# Prioritized backlog — 0.8.1 (post-Beta)

## Done in Phase 25 (0.8.1 beta hardening)

- Multi-axis coverage reporting (feasibility ≠ probes ≠ classification ≠ validated).
- Workspace isolation honesty + source fingerprint integrity after copy (still not OS sandbox).
- Static SQL: execute/executemany sinks, assignment-only LOW confidence, bound-parameter safe path.
- Profile limitation metadata on assess-repo; CLI help clarifies quick/standard/comprehensive.
- Vulnerable/secure SQL fixture expansion + Phase 25 regression tests.
- Operator-gated `scripts/live_lab_harness.py` (URL / auth / OpenAPI / Playwright / repo) — no unauthorized runs.

## P0 — Safety / correctness (remaining)

1. Expand automated regression for attestation surfaces (MCP omit deny) in packaging CI.
2. Harden remaining evidence export paths for redaction consistency.
3. Track FIXED only via Phase 18 evidence rules; audit any new claim paths.

## P1 — Accuracy / honesty (remaining)

4. Reduce false positives on SPA/soft-404 and static noise (fixture-driven).
5. Improve MANUAL procedure clarity for top 20 checklist IDs by pilot feedback volume.
6. Browser Playwright path reliability when `[browser]` extra installed.
7. ~~**(KI-09/10)** Document profile rule coverage; assignment-only dynamic SQL~~ — done in Phase 25.
8. Pilot lab pack: optional docker-compose for authorized loopback URL + browser scenarios (S3/S6).

## P2 — UX / maintainability

9. Split `cli.py` into `cli/commands/*` without renaming user-facing commands.
10. Split MCP tool registration by phase modules; keep tool names stable.
11. Add optional mypy (strictness tiered) to dev extras.

## P3 — Pilot ops

12. Optional export of aggregated, anonymized feedback stats (still local).
13. Wizard for first-run doctor + demo_apps walkthrough.
14. Deprecation timeline for `SECURITY_COACH_LEGACY_SOFT_ATTESTATION`.
15. Stronger workspace isolation (containers / OS sandbox) if product scope expands beyond directory_copy.

Feedback classes from `security-coach beta feedback --class …` should map into this backlog during triage.
