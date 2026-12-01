# Evidence policy (dynamic + shared + Phase 5 controls)

Every dynamic probe should produce findings with:

- Probe / check ID  
- Target / affected URL  
- Status + severity  
- Mapping confidence (from check-map)  
- Structured `evidence` (status, selected headers, redacted observations)  
- Remediation reference  

## Must not store

- Authorization headers  
- Session tokens / cookies values that are secrets  
- Passwords / API keys  
- Unredacted sensitive bodies  

Phase 1 `EvidenceRecord` + `redact_secrets` apply when lifecycle evidence is attached.

## Status integrity

| Status | Counts as PASS? |
|--------|-----------------|
| Pass | Only with evidence + eligible mapping |
| N/A | Requires justification + reviewer |
| Manual | Pending human review |
| Blocked | Never Pass (safety/gate) |
| Error | Never Pass |
| Fail | Defect signal (not Pass) |

PARTIAL / INDIRECT / UNSUPPORTED rules are enforced in `core/evaluation.py` and `result_policy.py`.

## Phase 5 control policy (per control)

Embedded in each control’s `evidence_requirements` (`core/control_intelligence.py`) and enforced again in `core/control_evaluator.py`:

| Rule | Behavior |
|------|----------|
| **Missing ≠ Pass** | No related findings → `control_result` **Manual**, rationale `absent_check_is_not_pass` |
| **Stale ≠ current Pass** | Pass probe evidence older than **168h** (7d) is treated as stale; rolled to **Manual** with note |
| **INDIRECT cannot Pass alone** | `indirect_cannot_pass`; mapping meta `sufficient_evidence=False` |
| **PARTIAL cannot Pass alone** | Unless assessment context sets `sufficient_evidence=True` for that evaluation |
| **UNSUPPORTED automation** | Linked checks cannot establish Pass or Fail → **Manual** |
| **Pass requirements** | `sufficient_positive_evidence` + `fresh_or_verified` |
| **N/A** | `justification` + `reviewer_identity` (manual workflow) |

Acceptable evidence sources vary by `automation_level` (e.g. pure MANUAL controls: Pass only from `manual_note`).

Query one control:

```bash
security-coach catalog show checklist.1   # includes evidence_requirements
```

MCP: `security_coach_get_control_evidence_policy`.

## Manual submissions

- PASS: evidence or notes required; `result_policy.validate_finding_status` + `finding_has_evidence`
- N/A: justification required
- Workflow: `manual_submission.by` / `.at`, optional `verified_by` after review (`manual_workflow.py`)

## CLI evidence listing

```bash
security-coach evidence <assessment_id> --json
```

Returns redacted evidence rows via `AssessmentService.get_evidence` (MCP: `security_coach_get_evidence`).
