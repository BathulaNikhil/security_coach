# Catalog integrity (Phase 0.5)

**Verified:** `security-coach catalog validate` → `ok: true`

| Check | Result |
|-------|--------|
| Checklist-70 count / unique ids | **70** / unique 1–70 |
| WSTG-136 count / unique ids | **136** / unique |
| Total controls | **206** |
| Registered probes | **40** |
| check-map entries | **40** (1:1 probes) |
| Bad checklist/WSTG refs | **0** |
| Remediation entries | **40** |
| Missing remediations | **0** |
| Invented OWASP IDs | **None** (IDs unchanged) |

## Remediation schema

Each `remediation.json` item includes (backward compatible):

- `id`, `title`, `why` / `impact`, `secure_pattern` / `remediation_guidance`
- `probe_ids`, `checklist_ids`, `wstg_ids`
- `frameworks` (where applicable), `verify`, `references`

## Result policy

| Status | Rule |
|--------|------|
| PASS | Requires evidence/detail; UNSUPPORTED mapping cannot be PASS |
| FAIL | Supported finding |
| MANUAL | Human assessment / confirmation |
| BLOCKED | Safety/scope/gate |
| ERROR | Execution failure |
| N/A | Justification + reviewer |

`BLOCKED` / `ERROR` / `MANUAL` never count as Pass evidence.

Catalog row auto-Pass requires at least one **DIRECT** mapping confidence among contributing probes; PARTIAL/INDIRECT Pass signals become **Manual** (`partial_automation_needs_confirmation`).
