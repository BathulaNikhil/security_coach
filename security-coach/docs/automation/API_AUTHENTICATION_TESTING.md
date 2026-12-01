# API authentication testing (Phase 15)

Uses Phase 14 identities and the shared safety-aware HTTP transport.

## Probe

`api.openapi_auth_enforcement` — selects a protected operation from the OpenAPI inventory (declared security / non-public), then:

1. Calls anonymously.
2. Calls with configured bearer/role material when available.
3. Compares live status to the declared expectation.

## Results policy

| Situation | Result |
|---|---|
| No OpenAPI / no protected op | BLOCKED |
| Anonymous denied (401/403) | PASS for that scenario |
| Anonymous receives protected JSON success | FAIL when ownership/protection context is established |
| HTML soft-404 / inconclusive | MANUAL |
| Declared security in OpenAPI alone | never automatic PASS |

## Limitations

- Does not forge tokens or brute-force credentials.
- OAuth2/OIDC provider refresh automation is not implemented; missing provider config → BLOCKED/MANUAL via Phase 14 gates.
- Spec security schemes are observations until live behavior is tested.
