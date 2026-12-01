# Finding confidence tiers

Normalized confidence for Phase 6 risk **dimension B** and correlation eligibility. Distinct from assessment **Pass/Fail** and from static-only evidence tags (those feed into these rules).

## Tiers

| Tier | Meaning | Typical use in risk-v1 |
|------|---------|------------------------|
| **HIGH** | Direct, fresh, positive evidence for the claimed condition | Full weight on B; correlation edges allowed as `strong` |
| **MEDIUM** | Plausible signal with gaps (partial mapping, heuristic static, older evidence) | B capped ~60; correlations require extra evidence fields |
| **LOW** | Weak or indirect signal; treat as hypothesis | B capped ~35; prefer Manual review before queue promotion |
| **INSUFFICIENT** | Cannot defend the finding status from stored evidence | B = 0 for scoring; exclude from attack-path `CONFIRMED_*`; may still list for triage |

## Assignment rules (deterministic order)

Evaluate first matching rule; record `confidence_rule_id` in risk slice.

1. **INSUFFICIENT** if any:
   - `status` is Error/Blocked and no structured evidence blob.
   - PASS/FAIL asserted but `finding_has_evidence` policy fails (`result_policy`).
   - Evidence older than control stale window (168h) **and** no `verified_at` — tier INSUFFICIENT unless manual re-verification recorded.

2. **HIGH** if all:
   - Mapping confidence is **DIRECT** (dynamic or static rule marked DIRECT), **or** dynamic probe with explicit positive observation in evidence.
   - Static: rule `mapping_confidence` DIRECT and not `confirmed=False` taint-only limitation.
   - Evidence includes required keys for the check class (per `evidence-policy`).

3. **LOW** if any:
   - Mapping **UNSUPPORTED** or static taint with `confirmed=False`.
   - Heuristic-only static (documented LOW-by-design classes).
   - Duplicate **related** sibling (non-canonical) without independent evidence.

4. **MEDIUM** — default for remaining Pass/Fail/Manual with partial evidence.

Manual submissions: PASS with reviewer + evidence → at least MEDIUM; PASS without evidence → INSUFFICIENT.

## Output shape (per finding)

```json
{
  "confidence_tier": "MEDIUM",
  "confidence_rule_id": "partial_mapping_default",
  "inputs": ["mapping_confidence:PARTIAL", "evidence.age_hours:12"]
}
```

## Downstream effects

| Consumer | Behavior |
|----------|----------|
| `risk-scoring.md` B | Tier caps numeric B |
| `finding-correlation.md` | LOW+ cannot form `CONFIRMED_*` alone |
| `attack-path-analysis.md` | INSUFFICIENT excluded from confirmed path nodes |
| `remediation-priority.md` | INSUFFICIENT → **REVIEW_REQUIRED** band floor |

## CLI / MCP

```bash
security-coach risk explain <assessment-id> <finding-id>
```

MCP: `security_coach_get_finding_confidence`, `security_coach_explain_risk_score`.