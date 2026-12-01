# Phase 1 contracts — shared assessment core

These modules sit **above** Mode A/B/C engines. They do not replace `runner.py`, `static/runner.py`, or project merge — they define durable shapes and evaluation rules those engines can adopt later.

Package: `security_coach.core`

| Module | Role |
|--------|------|
| `lifecycle` | Assessment phase machine + `AssessmentRecord` |
| `findings` | `CanonicalFinding` unifying dynamic/static findings |
| `evidence` | Typed `EvidenceRecord`, secret redaction, validation |
| `evaluation` | Control rollup from probe results + mapping confidence |

## Lifecycle (`AssessmentPhase` / `AssessmentRecord`)

Phases:

`CREATED → VALIDATING → RUNNING → EVIDENCE_COLLECTION → EVALUATING → COMPLETED`

Terminal / branch: `FAILED`, `CANCELLED`, `PARTIALLY_COMPLETED` (may resume to `RUNNING` / `EVALUATING` / `COMPLETED`).

`AssessmentRecord.transition(phase)` enforces the allow-list. Mode is `url` | `repo` | `project`. Catalog/engine versions travel with the record for reproducibility.

## Canonical findings

`CanonicalFinding` lifts legacy `models.Finding` via `from_legacy_finding(finding, source_engine)`.

- `control_ids`: `{ "checklist": [...], "wstg": [...] }`
- `source_engine`: `dynamic` | `static` | `hybrid` | `manual`
- Locus fields (`file_path`, `line_*`) for static hits
- `evidence_ids` point at `EvidenceRecord`s (not embedded raw blobs)

## Evidence

Allowed types: `http_header`, `http_status`, `file_snippet`, `config`, `manual_note`.

- `redact_secrets(text)` strips key material before persist
- `EvidenceRecord.create(...)` always redacts
- `validate_evidence(...)` rejects unknown types and **unredacted secrets**

## Evaluation rules (`evaluate_control_status`)

Inputs: `probe_results` (list of probe dicts) + `mapping_meta`.

| Confidence | Independent PASS | Independent FAIL |
|------------|------------------|------------------|
| **DIRECT** | Yes (with evidence) | Yes |
| **PARTIAL** | Only if `mapping_meta["sufficient_evidence"]` | Yes |
| **INDIRECT** | Never | Yes |
| **UNSUPPORTED** | Never | Never (control stays Manual) |

Additional:

- Multiple contributing Pass probes need **independent** evidence (`evidence_ids` not shared/nested).
- Empty probe set → Manual.
- Weak Pass without eligibility → Manual with an explicit reason string.

Return shape includes `status`, `reason`, `mapping_confidence`, `contributing_probes`, `pass_eligible`, `independent_evidence`.

## Non-goals (Phase 1)

- No rewrite of Mode A/B/C engines
- No SQLite schema cutover (records are serializable via `to_dict` / `from_dict` for a later store v2)
- No exploit payloads or offensive procedures

## Import

```python
from security_coach.core import (
    AssessmentPhase,
    AssessmentRecord,
    CanonicalFinding,
    EvidenceRecord,
    evaluate_control_status,
    redact_secrets,
    validate_evidence,
)
```
