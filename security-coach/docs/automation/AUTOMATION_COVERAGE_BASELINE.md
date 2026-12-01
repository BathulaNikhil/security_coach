# Automation Coverage Baseline — Security Coach 0.8.0 (Phase 17)

Generated: 2026-12-01T16:30:00Z

## Verified current classification (implemented honesty)

| Level | Count |
|-------|------:|
| AUTOMATED | 25 |
| PARTIAL | 42 |
| MANUAL | 137 |
| UNSUPPORTED | 2 |
| **Total** | **206** |

Source: live control-intelligence. Phase 17 adds opt-in HTTP+DOM browser probes (68 dynamic probes). See `PHASE17_BROWSER_SECURITY.md`.

## Feasibility distribution (theoretical)

| Feasibility | Count |
|-------------|------:|
| FULLY_AUTOMATABLE | 29 |
| AUTOMATABLE_WITH_CREDENTIALS | 27 |
| AUTOMATABLE_WITH_CONFIGURATION | 28 |
| PARTIALLY_AUTOMATABLE | 113 |
| HUMAN_JUDGMENT_REQUIRED | 7 |
| UNSUPPORTED | 2 |

## Domain audit coverage

| Domain | Count |
|--------|------:|
| ops_api_cicd | 33 |
| injection | 31 |
| implemented_partial | 22 |
| authentication | 21 |
| transport | 16 |
| browser_client | 14 |
| implemented | 13 |
| recon_exposure | 11 |
| business_logic | 11 |
| configuration | 8 |
| session | 8 |
| api | 6 |
| wasm | 6 |
| unsupported | 2 |
| authorization | 2 |
| cryptography | 2 |

- Transport-preserved IDs: **16** (`audit_version=12.1-transport`)
- Phase 12.2 newly domain-audited: **190**
- Planned-only MANUAL candidates: **148**
- P0 planned (priority 1 + planned_only): **12**
- P1 candidates (priority 2): **148**

Machine registry: `src/security_coach/data/automation-feasibility.json`
