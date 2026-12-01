# API authorization testing (Phase 15)

Schema-informed authorization builds on Phase 14 roles, ownership, and tenant fixtures.

## Probes

| Probe | Control focus | Behavior |
|---|---|---|
| `api.openapi_bola` | Object-level (BOLA/IDOR) | Role A requests Role B synthetic object URL; validates deny vs cross-object grant |
| `api.openapi_bfla` | Function-level (BFLA) | Low role attempts admin-tagged / configured admin path |
| `authz.tenant_isolation` | Tenant (Phase 14) | Cross-tenant synthetic access; OpenAPI may hint tenant params but does not auto-PASS |

## Prerequisites

- `--confirm-test-accounts` / authorized test accounts
- Configured roles with known synthetic resource IDs
- OpenAPI path (`--openapi`) for schema-driven selection when used

## Evidence rules

- HTTP 200 alone ≠ BOLA FAIL; response must indicate the wrong resource or unauthorized grant under known ownership.
- HTTP 403 alone ≠ blanket PASS for all authorization.
- Missing identities/tenants → BLOCKED, never PASS.
- Secrets and raw bodies are redacted; identity refs and status codes are stored.
