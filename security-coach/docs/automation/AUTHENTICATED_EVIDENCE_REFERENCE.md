# Authenticated evidence reference

## Always include (when available)

- `scenario_id`
- Sanitized identity refs (`identity_id`, `role`, `tenant_id`)
- `expected_decision` / `actual_decision` (or `access_class`)
- Response status
- Fingerprints (`fp`, cookie `value_fp`)
- `limitation` / `evidence_strength`

## Never include

- Passwords, bearer tokens, API keys
- Raw `Cookie` / `Set-Cookie` values
- Refresh tokens
- Full sensitive response bodies

## Result policy reminders

| Result | Authenticated meaning |
|---|---|
| PASS | Specific tested property held for configured scenario |
| FAIL | Demonstrated unauthorized access / weak session behavior |
| MANUAL | Ambiguous ownership or SPA soft-404 |
| BLOCKED | Missing confirm/credentials/tenants/URLs |
| ERROR | Transport/execution failure |
| N/A | Property not applicable (e.g. no cookie to rotate) |

Login success alone never proves authentication security.
