# Risk scoring — model `risk-v1`

Phase 6 scores **already-stored findings**. Scoring does not change probe/static status and does not imply successful exploitation.

## Model identity

| Field | Value |
|-------|--------|
| `model_id` / `model_version` | `risk-v1` (`SCORING_MODEL_VERSION`) |
| Stored on | Assessment `meta.risk_intelligence` + `meta.risk_snapshots` |

## Dimensions (always exposed)

Every scored finding returns **four dimensions**. A lone headline number without breakdown is invalid.

| Dim | Name | Behavior |
|-----|------|----------|
| **A** | Technical severity | 0–100 from severity enum (info…critical) |
| **B** | Evidence confidence | Factor from HIGH/MEDIUM/LOW/INSUFFICIENT |
| **C** | Environmental risk | `unknown` unless assessment supplies criticality/exposure — **never invented** |
| **D** | Remediation priority | Assigned by prioritization service; not silently folded into composite |

## Composite (documented)

```text
composite = min(round(A × confidence_factor), status_cap)
```

- Confidence factors: HIGH 1.0 · MEDIUM 0.85 · LOW 0.65 · INSUFFICIENT 0.35  
- Status caps: Pass/N/A → 0; Fail → 100; Manual/Blocked/Error lower caps  
- When C is `unknown`, it is **excluded** from the composite (reported separately)

Each score includes: `final_score`, `severity`, `confidence`, `contributing_factors`, `missing_information`, `scoring_rationale`, `model_version`.

Changing weights requires a **new model version** — comparisons warn on mismatch.

## CLI / MCP

```bash
security-coach risk explain <assessment-id> <finding-id>
security-coach risk <assessment-id>
```

MCP: `security_coach_explain_risk_score`, `security_coach_get_finding_risk`, `security_coach_get_risk_overview`.

## Honesty

Scores are explainable technical risk — **not** proof of real-world exploitability.
