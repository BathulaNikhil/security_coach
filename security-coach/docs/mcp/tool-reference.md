# MCP tool reference

## Assessment

| Tool | Purpose |
|------|---------|
| `security_coach_assess_url` | Dynamic assessment (`profile`, `authorization_confirmed`, API gates) |
| `security_coach_assess_repo` | Static assessment |
| `security_coach_assess_project` | Combined |

## Inspection

| Tool | Purpose |
|------|---------|
| `security_coach_get_status` | Secured badge / summary |
| `security_coach_get_findings` | Paginated findings |
| `security_coach_get_finding` | One finding |
| `security_coach_explain_finding` | Attack path + remediation |
| `security_coach_get_evidence` | Evidence (redacted) |

## Remediation

| Tool | Purpose |
|------|---------|
| `security_coach_get_remediation` | Fix guidance |
| `security_coach_get_fix_queue` | Prioritized open items |
| `security_coach_get_verification_steps` | Verify guidance |

## Compare / report

| Tool | Purpose |
|------|---------|
| `security_coach_compare_assessments` | Diff runs |
| `security_coach_generate_report` | Markdown |
| `security_coach_export_assessment` | json \| markdown |

## Catalog

| Tool | Purpose |
|------|---------|
| `security_coach_get_catalog` | Catalog summary/lists |
| `security_coach_get_control` | One control |
| `security_coach_get_coverage` | Matrix / assessment coverage |
| `security_coach_validate_catalog` | Integrity check |

## Manual

| Tool | Purpose |
|------|---------|
| `security_coach_get_pending_manual_checks` | Pending manuals |
| `security_coach_submit_manual_result` | PASS requires evidence; N/A requires justification; history kept |
| `security_coach_get_manual_procedure` | Phase 5 structured procedure + workflow states |

## Control intelligence (Phase 5)

| Tool | Purpose |
|------|---------|
| `security_coach_get_control_coverage` | Multi-axis report (axes A–I); optional `assessment_id` |
| `security_coach_get_control_evidence_policy` | Pass/Fail/N/A rules + limitations for one `control_id` |
| `security_coach_get_control_applicability` | `applicable` \| `not_applicable` \| `unknown`; optional `repository_path` |
| `security_coach_get_coverage_breakdown` | Group by `category`, `stack`, `engine`, `source_catalog`, `automation`, `severity` |

`security_coach_get_control` now prefers bundled intelligence (`control-intelligence.json`) plus fix guidance.

## Risk intelligence (Phase 6)

| Tool | Purpose |
|------|---------|
| `security_coach_get_risk_overview` | Summary + `risk-v1` model version |
| `security_coach_get_finding_risk` | Per-finding score + dimensions A–D |
| `security_coach_get_finding_confidence` | HIGH/MEDIUM/LOW/INSUFFICIENT |
| `security_coach_get_correlations` | Evidence-based correlations |
| `security_coach_get_duplicate_groups` | Duplicate candidates (originals kept) |
| `security_coach_get_attack_paths` | Defensive path relationships |
| `security_coach_get_remediation_priorities` | Priority queue + REVIEW_REQUIRED |
| `security_coach_explain_risk_score` | Full scoring rationale |
| `security_coach_compare_risk_snapshots` | Snapshot diff; model-mismatch warning |

## Meta

| Tool | Purpose |
|------|---------|
| `security_coach_server_info` | Version / transport |

## Continuous verification (Phase 7)

| Tool | Purpose |
|------|---------|
| `security_coach_verify_assessment` | Re-verify open findings via existing engines |
| `security_coach_verify_finding` | Single-finding verification |
| `security_coach_get_verification_plan` | Plan (engine, scope, evidence requirements) |
| `security_coach_get_verification_status` | Run status by verification id |
| `security_coach_get_verification_history` | Per-finding history |
| `security_coach_get_regressions` | Regression report |
| `security_coach_get_verification_report` | Structured report |

**Tool count:** 21 + 5 + 9 + **7** Phase 7 (42 canonical `security_coach_*` names; legacy aliases unchanged).

Responses include `success`/`ok`, and on failure `error` + `detail`. Sensitive keys are redacted.
