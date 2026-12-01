# Authorized demo applications (Beta pilot)

**Lab / fixture use only.** Do not point Security Coach at third-party systems without written authorization.

These demos pair **known-vulnerable** samples with **secure counterparts** for accuracy evaluation during controlled Beta pilots.

| Demo | Vulnerable | Secure | Primary signals |
|------|------------|--------|-----------------|
| SQL parameterization | `sql_lab_vuln/` | `sql_lab_secure/` | `static.python.sql_injection` |
| Broader static rules | `../../tests/fixtures/static_vuln/` | `../../tests/fixtures/static_safe/` | secrets, XSS, cmd/sql patterns |
| Remediation patch lab | `../../tests/fixtures/remediation_lab/` | (apply in isolated workspace) | Phase 19–20 patch lifecycle |
| Browser DOM markers | `../../tests/fixtures/browser_lab/` | — | Phase 17 passive browser |
| OpenAPI inventory | `../../tests/fixtures/openapi_lab.json` | — | Phase 15 inventory |

## Reproduce (offline)

```bash
security-coach assess-repo examples/demo_apps/sql_lab_vuln --mode auto --by beta-demo --json
security-coach assess-repo examples/demo_apps/sql_lab_secure --mode auto --by beta-demo --json
```

Expect Fail on vuln (`cursor.execute` + f-string SQL) under `profile=standard|comprehensive`
(quick profile skips Python injection rules). Secure demo uses bound parameters only.

## Live URL / auth / browser

Only against **your** lab apps. See `docs/beta/TEST_SCENARIOS.md`. Never use production customer data in Beta feedback bundles.
