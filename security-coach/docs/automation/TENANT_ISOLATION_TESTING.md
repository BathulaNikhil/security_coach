# Tenant isolation testing

## Prerequisites

- `--allow-authenticated` + `--confirm-test-accounts`
- Two distinct tenant IDs (`tenant_id_a` / `tenant_id_b` or `tenants` map)
- Identity A credentials
- `tenant_object_url_template` containing `{tenant_id}` and `{id}`
- Synthetic `object_id_b` owned by tenant B

Missing any of the above → **BLOCKED** (never PASS).

## Probe

`authz.tenant_isolation` — Identity A requests Tenant B’s object URL.

| Classification | Meaning |
|---|---|
| denied (401/403) | PASS for this scenario |
| granted JSON/non-HTML 200 | FAIL |
| SPA soft-404 HTML | MANUAL |
| Missing config | BLOCKED |

Tenant IDs appear in evidence; private payload contents do not.
