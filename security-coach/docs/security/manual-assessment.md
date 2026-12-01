# Manual assessment workflow (Phase 5)

Guided, non-destructive review for **MANUAL** and **PARTIAL** controls. Module: `manual_workflow.py`.

## Workflow states

```
PENDING → IN_REVIEW → SUBMITTED → VERIFIED
                              ↘ REJECTED → (resubmit → SUBMITTED)
```

| State | Meaning |
|-------|---------|
| **PENDING** | Default; no reviewer active |
| **IN_REVIEW** | Reviewer claimed the manual finding |
| **SUBMITTED** | Pass/Fail/N/A/Blocked/Manual recorded with evidence |
| **VERIFIED** | Second-party accepted the submission |
| **REJECTED** | Verifier sent back to **Manual** status |

History is appended to `assessment.meta.manual_history` (no silent overwrite). Submit stores `prior_evidence_snapshot`.

## Procedure structure (`enrich_manual_procedure`)

Returns JSON with: `purpose`, `security_risk`, `attacker_scenario_defensive`, `preconditions`, `required_permissions`, `steps`, `expected_secure_behavior`, `insecure_behavior_indicators`, `evidence_to_collect`, pass/fail/blocked criteria, `remediation_guidance`, `verification_steps`, `limitations`, `workflow_states`, `safety`.

Base steps come from `catalog_matrix` templates; intelligence fields come from `get_control`.

## CLI

```bash
# Structured procedure for a catalog ref
security-coach manual show checklist.12
security-coach manual show wstg.WSTG-ATHN-01

# Workflow rows for an assessment (manual.* findings only)
security-coach manual list <assessment_id>
security-coach manual list <assessment_id> --json

# Still awaiting submission (Phase 4 helper)
security-coach manual pending <assessment_id>

# Submit — PASS requires evidence or notes; N/A requires justification
security-coach manual submit <assessment_id> manual.checklist.12 pass \
  --evidence "config snippet redacted" --by reviewer@example.com
```

MCP: `security_coach_get_manual_procedure`, `security_coach_get_pending_manual_checks`, `security_coach_submit_manual_result` (workflow via shared service).

## Check IDs

- `manual.checklist.<N>`
- `manual.wstg.<WSTG-ID>`

Manual findings override automated rollup in `evaluate_control` when present.

## Verification API

`verify_manual_result(assessment_id, check_id, verifier=..., accept=True|False)` — not exposed as a dedicated CLI subcommand yet; state transitions mirror submit/reject rules in code.