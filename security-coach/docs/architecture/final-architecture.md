# Architecture (as implemented) — Phase 1

```
CLI (assess-url | assess-repo | assess-project | …)
MCP (assess_url | assess_repository | assess_project | …)
        │
        ▼
┌──────────────────────────────────────────────────────┐
│ Shared assessment lifecycle (core/lifecycle, engine) │
│ CREATED → VALIDATING → RUNNING → EVIDENCE_COLLECTION │
│         → EVALUATING → COMPLETED                     │
│ (+ FAILED | CANCELLED | PARTIALLY_COMPLETED)         │
└──────────────────────────┬───────────────────────────┘
                           │
          ┌────────────────┴────────────────┐
          ▼                                 ▼
┌───────────────────┐             ┌────────────────────┐
│ Dynamic engine    │             │ Static engine      │
│ runner.py         │             │ static/runner.py   │
│ checks/* (40)     │             │ analyzers/*        │
│ probes/http.py    │             │ walk (bounded)     │
└─────────┬─────────┘             └──────────┬─────────┘
          │                                  │
          └────────────────┬─────────────────┘
                           ▼
              CanonicalFinding + EvidenceRecord
                           │
              evaluation.py (confidence policy)
              comparison.py (run diffs)
              secured.py (Secured / Partial gates)
                           │
              ┌────────────┴────────────┐
              ▼                         ▼
         store.py                  storage/
         (legacy blob)             migrations + Persistence
                                   projects, assessments_v2,
                                   findings_v2, evidence,
                                   remediation, verification,
                                   history, audit_events
```

## Contracts (`src/security_coach/core/`)

| Module | Role |
|--------|------|
| `lifecycle.py` | `AssessmentRecord`, phases, legal transitions |
| `findings.py` | `CanonicalFinding` (dynamic + static) |
| `evidence.py` | `EvidenceRecord`, redaction, integrity hash, validate |
| `evaluation.py` | Control PASS policy by mapping confidence |
| `comparison.py` | Diff runs; absence ≠ resolved |
| `engine.py` | Shared lifecycle driver + optional SQLite persist |

Catalogs remain in `src/security_coach/data/`. Modes A/B/C engines are stable and reuse the lifecycle envelope.
