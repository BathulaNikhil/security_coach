# Authenticated test configuration

## Confirm test accounts

Authenticated probes refuse to run until you confirm identities are authorized **test/synthetic** accounts:

```bash
security-coach assess https://lab.example \
  --allow-authenticated --confirm-test-accounts \
  --auth-user tester --auth-pass '***' \
  --login-url /api/login --logout-url /api/logout \
  --authz-protected-url /api/me
```

Or in JSON (`authorized_test_accounts: true`).

## Environment variables

| Variable | Purpose |
|---|---|
| `SECURITY_COACH_AUTH_USER` | Test username |
| `SECURITY_COACH_AUTH_PASS` | Test password (memory only) |
| `SECURITY_COACH_AUTH_TOKEN` | Bearer token |
| `SECURITY_COACH_CONFIRM_TEST_ACCOUNTS` | `1`/`true` confirms test accounts |

Config files must **not** store passwords in `SECURITY_COACH_CONFIG` (banned keys).

## Identities file (`--identities-json`)

```json
{
  "authorized_test_accounts": true,
  "login_url": "/api/login",
  "logout_url": "/api/logout",
  "protected_url": "/api/me",
  "admin_url": "/admin",
  "object_url_template": "/api/object/{id}",
  "tenant_object_url_template": "/api/tenants/{tenant_id}/objects/{id}",
  "object_id_b": "obj-b",
  "tenant_id_a": "tenant-a",
  "tenant_id_b": "tenant-b",
  "auth": { "username": "tester", "password": "use-env-preferentially" },
  "identities": {
    "a": {
      "identity_id": "user-a",
      "role": "standard",
      "tenant_id": "tenant-a",
      "token": "ROLE_A_TOKEN",
      "capabilities": ["read_own"]
    },
    "b": {
      "identity_id": "user-b",
      "role": "standard",
      "tenant_id": "tenant-b",
      "object_id": "obj-b",
      "token": "ROLE_B_TOKEN"
    }
  },
  "tenants": {
    "tenant-a": { "label": "Synthetic A" },
    "tenant-b": { "label": "Synthetic B" }
  }
}
```

Passwords/tokens remain in process memory for the assessment run only.
