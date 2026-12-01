# Phase 15 — Schema-Driven Authenticated API Security

**Status:** COMPLETE_WITH_LIMITATIONS  
**Package:** 0.8.0

## Honesty (measured)

| Level | Count |
|---|---:|
| AUTOMATED | 25 |
| PARTIAL | **31** |
| MANUAL | **148** |
| UNSUPPORTED | 2 |

Probes: **52**.

## Implemented

| Area | Module / probe |
|---|---|
| OpenAPI 3.x JSON ingest | `security_coach.openapi` |
| External `$ref` rejection | parser safety scan |
| Operation inventory | `api.openapi_inventory` |
| Declared auth vs live | `api.openapi_auth_enforcement` |
| BOLA | `api.openapi_bola` |
| BFLA | `api.openapi_bfla` |
| Excess exposure (names) | `api.openapi_excess_exposure` |
| Required-field sample | `api.openapi_schema_input` |
| Gated synthetic write | `api.openapi_safe_write` |

## Control mapping (PARTIAL — implemented honesty)

| Control | Scenario |
|---|---|
| `wstg.WSTG-APIT-01` | Inventory + schema input sample |
| `wstg.WSTG-APIT-02` | BOLA / object-level synthetic access |
| `wstg.WSTG-APIT-03` | Excess / sensitive-named response fields |
| `wstg.WSTG-APIT-04` | BFLA + gated safe write |
| `wstg.WSTG-APIT-05` | Live auth enforcement vs declared security |
| `wstg.WSTG-APIT-06` | Related API misuse / input (schema omit sample) |
| `wstg.WSTG-APIT-07` | Related API authz surface (inventory + probes) |

Still MANUAL (not promoted): `APIT-09`, `APIT-10`, `APIT-99`.

## Gates

- API probes: `--allow-api-probes` or `--api-base` / `--openapi`
- Auth scenarios: Phase 14 confirm + identities
- Writes: `--allow-api-write-tests` + `test_environment` + synthetic body + cleanup body (no DELETE)

## CLI / MCP

- `security-coach openapi validate|inventory <path>`
- `security-coach assess ... --openapi spec.json`
- MCP: `security_coach_openapi_inventory`

## Limitations

- YAML requires optional PyYAML; JSON preferred.
- External `$ref` never fetched.
- Spec ≠ enforcement; inventory PASS is specification-only.
- Single-sample BOLA/BFLA/auth checks.
- No OAuth provider automation, GraphQL, gRPC, or webhook suites.
