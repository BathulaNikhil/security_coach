# Remediation priority bands

Ordered fix queue for an assessment after dedupe, confidence, scoring (`risk-v1` dimension D), and optional path context. **Bands are not CVE scores.**

## Bands

| Band | Intent | Typical triggers (any may apply) |
|------|--------|-----------------------------------|
| **CRITICAL** | Address before wider exposure; secrets, auth bypass class, confirmed high-impact exposure | Canonical finding: A ≥ 80, confidence HIGH, exposure_amplifies edge or CRITICAL severity class |
| **HIGH** | Fix in current sprint | Fail status + MEDIUM+ confidence + A ≥ 60 |
| **MEDIUM** | Scheduled hardening | Fail or Manual with solid MEDIUM evidence |
| **LOW** | Hygiene / defense-in-depth | LOW confidence fails, partial static hits |
| **REVIEW_REQUIRED** | Human must validate before work | INSUFFICIENT confidence, UNSUPPORTED automation, stale evidence, or policy-blocked status |

## Ordering within a band

1. Band severity (CRITICAL first).
2. Descending `risk-v1` composite (with rationale present).
3. Canonical finding before duplicates.
4. Stable `finding_id`.

Duplicates map to canonical queue position; display note: `queued_via_canonical`.

## Output

`fix_queue[]` entries:

- `finding_id`, `band`, `composite`, `confidence_tier`, `canonical`, `summary`, `verification_pointer` (remediation / verify doc ids).

Cap list length with `MAX_REPORT_FINDINGS`; include `truncated_queue` when trimmed.

## CLI / MCP

```bash
security-coach risk fix-priority <assessment-id>
```

MCP: `security_coach_get_remediation_priorities`.

Complements Phase 4 `security_coach_get_fix_queue`; Phase 6 queue adds risk-v1 fields and REVIEW_REQUIRED for low confidence.

## Honesty

- Band **REVIEW_REQUIRED** is success behavior when evidence is weak — not a failure of the tool.
- No automatic ticket creation or code patches; export only.