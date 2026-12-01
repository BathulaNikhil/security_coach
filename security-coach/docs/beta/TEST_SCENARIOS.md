# Beta pilot — reproducible test scenarios

All scenarios are **authorized lab / fixture** unless the pilot operator explicitly authorizes a live URL they maintain.

## S1 — Fresh install smoke

```bash
python -m venv .venv && source .venv/Scripts/activate   # or Windows Activate.ps1
pip install -e .
security-coach doctor
security-coach catalog validate
security-coach config --json
```

Expect: `doctor.ok`, catalog `total_206=206`.

## S2 — Repository scanning (vuln vs secure)

```bash
# SQL injection rules require standard|comprehensive (not quick)
security-coach assess-repo examples/demo_apps/sql_lab_vuln --mode auto --profile standard --by beta --json
security-coach assess-repo examples/demo_apps/sql_lab_secure --mode auto --profile standard --by beta --json
security-coach assess-repo tests/fixtures/static_vuln --mode auto --profile quick --by beta --json
security-coach assess-repo tests/fixtures/static_safe --mode auto --profile quick --by beta --json
```

Track: Fail counts (vuln > secure), MANUAL/BLOCKED/ERROR histogram. Expect `static.python.sql_injection` on sql_lab_vuln only.

## S3 — Live URL assessment (authorized lab only)

```bash
security-coach assess http://127.0.0.1:<lab-port>/ \
  --authorization-confirmed --mode auto --profile quick --by beta --json
```

Expect: metadata IP blocked; private allowed unless `SECURITY_COACH_DENY_PRIVATE=1`.

## S4 — Authenticated testing

```bash
security-coach auth-prereq --allow-authenticated --confirm-test-accounts --json
# Then assess with --allow-authenticated + --identities-json examples/auth-identities.example.json
# (fill with synthetic lab accounts only)
```

Expect: without flags → BLOCKED for gated modules (not Pass).

## S5 — OpenAPI

```bash
security-coach openapi validate tests/fixtures/openapi_lab.json --json
# Optional: assess with --openapi tests/fixtures/openapi_lab.json --allow-api-probes --authorization-confirmed
```

## S6 — Browser (passive)

```bash
security-coach browser discover http://127.0.0.1:<lab>/ --json
# Optional: pip install -e ".[browser]" && playwright install chromium
# security-coach browser inspect http://127.0.0.1:<lab>/ --prefer-playwright --json
```

## S7 — Remediation lifecycle

```bash
# After static FAIL on sql_lab_vuln:
security-coach remediate generate --assessment <id> --finding static.python.sql_injection --repo examples/demo_apps/sql_lab_vuln
security-coach patch generate --assessment <id> --remediation <rid> --repo examples/demo_apps/sql_lab_vuln
security-coach patch validate --assessment <id> <patch_id> --repo examples/demo_apps/sql_lab_vuln
security-coach patch approve --assessment <id> <patch_id>
security-coach workspace create --repo examples/demo_apps/sql_lab_vuln --assessment <id>
security-coach patch apply --assessment <id> <patch_id> --workspace <wid> --confirm-apply
security-coach remediate report --assessment <id> <rid> --json
```

Expect report `distinctions.fixed=false`, `live_verified=false`, `isolated_applied=true` after apply.

## S8 — Persistence / recovery

```bash
security-coach db backup --dest /tmp/sc-backup.db
security-coach db integrity
# restore only in pilot throwaway DBs:
# security-coach db restore /tmp/sc-backup.db --force
```

## S9 — MCP integration

Configure Cursor with `examples/mcp-client.example.json`. Call `security_coach_server_info`, `security_coach_validate_catalog`, then assess with **explicit** `authorization_confirmed=true`.

## S10 — Feedback / support

```bash
security-coach beta feedback --summary "false positive on X" --class false_positive --json
security-coach beta support-bundle --assessment <id> --note "repro steps" --json
```

Expect: local paths only; `privacy.transmitted=false`; secrets redacted.
