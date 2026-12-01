# Multi-role authorization testing

## Identities

Roles are configurable labels (`standard`, `admin`, `readonly`, …). Each identity evidence record includes:

- `identity_id` (non-secret)
- `role`
- `tenant_id` (optional)
- `capabilities` (optional)
- `has_auth_material` (boolean — never the secret itself)

## Scenarios

| Probe | Expected decision | Notes |
|---|---|---|
| `authz.unauth_protected` | deny | SPA soft-404 aware |
| `authz.horizontal_idor` | deny | Role A → Role B object; ownership markers strengthen FAIL |
| `authz.vertical_admin` | deny | Low role → `admin_url` |

HTTP 403 alone is not claimed as complete authorization coverage. HTML 200 matching the SPA shell → **MANUAL**.

## Limitations

- Single configured object / admin URL samples.
- No destructive write/update suites by default.
- Business-logic authorization remains MANUAL.
