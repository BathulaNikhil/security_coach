# Phase 22 — End-to-End Integration & Release Readiness

## Scope

Release-readiness validation for Security Coach **0.8.0** across Phases 0–21:

- Full workflow: Discover → Analyze → Validate → Impact → Recommend → Approve → Apply → Retest → Report
- CLI / MCP / service parity for assess, verify, compare, remediation, patch lifecycle
- Fresh install signals: catalog validate, migrations (SCHEMA **10**), wheel/sdist packaging
- Safety: attestation defaults, SSRF/metadata, workspace jail, redaction, confirm_apply
- Status honesty: PASS/FAIL/MANUAL/BLOCKED/ERROR/N/A; absence ≠ FIXED; Secured badge gates

## Automated gates (run locally)

```bash
python -m pytest tests/unit -q
ruff check src/security_coach tests --select E9,F63,F7,F82,F401,F841
python -c "from security_coach.catalog_validate import validate_catalogs; assert validate_catalogs()['ok']"
python -m pytest tests/unit/test_phase8_migrations.py tests/unit/test_phase103_packaging.py -q
python -m pytest tests/unit/test_phase22_e2e_integration.py -q
```

## Known limitations (not release blockers for Beta)

- Directory-copy workspaces are **not** OS sandboxes
- MCP/CLI soft-attestation policies differ by design (see Phase 21); use explicit `authorization_confirmed=true` in automation
- Honesty baseline **25 / 45 / 134 / 2** — not 206 fully automated
- mypy not in CI; ruff style select is syntax-focused
- Live URL / authenticated / browser Playwright paths need operator-authorized labs (fixtures cover offline paths)

## Verdict process

See the Phase 22 release-readiness report produced with the integration run (chat / CI artifact). Do not tag or publish without an explicit human release decision.
