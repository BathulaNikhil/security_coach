# Risk intelligence (Phase 6)

Post-assessment **analytics over stored findings**. Consumes persisted assessment output only — it does not probe URLs, run static engines, or execute project code.

**Status:** Implemented (Phase 6). Model `risk-v1`; suite baseline at completion **146 passed**.

## Architecture (logical)

```
                    ┌─────────────────┐
                    │ Assessment runs │
                    │ (dynamic/static │
                    │  / combined)    │
                    └────────┬────────┘
                             │ findings + evidence (SQLite)
                             ▼
┌──────────────┐    ┌────────────────────┐    ┌──────────────────┐
│ CLI          │───▶│ risk.service       │───▶│ Risk snapshot    │
│ risk …       │    │ (read-only slice)  │    │ (JSON in assess. │
└──────────────┘    └─────────┬──────────┘    │  meta / report)  │
                              │               └──────────────────┘
┌──────────────┐              │
│ MCP          │──────────────┘
│ security_    │   duplicate │ correlation │ scoring │ paths
│ coach_get_   │   detection   graph       risk-v1   (defensive)
│ risk_*       │
└──────────────┘
```

## Service boundary

| In scope | Out of scope |
|----------|----------------|
| Read findings/evidence for one `assessment_id` | New checks, probes, or repo walks |
| Score, dedupe, correlate, rank **existing** rows | Network I/O to targets |
| Explain rationale (dimensions, relationships) | Exploit steps, payloads, or “auto-fix” execution |
| Enforce caps in `src/security_coach/risk/limits.py` | Replacing Phase 4 per-finding `explain_finding` / catalog attack narratives |

**Entry points:**

```bash
security-coach risk <assessment-id>
security-coach risk findings|correlations|duplicates|attack-paths|fix-priority <assessment-id>
security-coach risk compare <old-id> <new-id>
security-coach risk explain <assessment-id> <finding-id>
```

MCP: `security_coach_get_risk_overview`, `security_coach_get_finding_risk`, `security_coach_get_finding_confidence`, `security_coach_get_correlations`, `security_coach_get_duplicate_groups`, `security_coach_get_attack_paths`, `security_coach_get_remediation_priorities`, `security_coach_explain_risk_score`, `security_coach_compare_risk_snapshots`.

Public API: `build_risk_intelligence`, `explain_finding_risk`, `get_risk_slice` (`risk/__init__.py` → `AssessmentService`).

## Processing pipeline (order)

1. Load findings (respect `MAX_FINDINGS_PROCESSED`).
2. **Duplicate detection** — group without deleting source rows (`docs/security/duplicate-detection.md`).
3. **Confidence normalization** — per-finding tier (`docs/security/finding-confidence.md`).
4. **Correlation** — typed edges with evidence (`docs/security/finding-correlation.md`).
5. **Scoring** — model `risk-v1`, four dimensions + rationale (`docs/security/risk-scoring.md`).
6. **Attack-path analysis** — defensive graph labels only (`docs/security/attack-path-analysis.md`).
7. **Remediation priority** — queue bands (`docs/security/remediation-priority.md`).

Skipped or truncated steps must say so in output (`truncated: true`, `reason`).

## Hard limits

From `risk/limits.py` (live defaults):

| Constant | Default | Purpose |
|----------|--------:|---------|
| `MAX_FINDINGS_PROCESSED` | 500 | Cap input set per build |
| `MAX_DUPLICATE_GROUPS` | 100 | Dedupe output |
| `MAX_CORRELATION_CANDIDATES` | 200 | Pairwise budget |
| `MAX_CORRELATIONS_OUT` | 150 | Edges returned |
| `MAX_ATTACK_PATH_DEPTH` | 3 | Path traversal depth |
| `MAX_ATTACK_PATHS` | 50 | Paths returned |
| `MAX_REPORT_FINDINGS` | 200 | Summary/report attachment |

When limits bite, prefer **deterministic truncation** (stable sort by severity, then `finding_id`) over silent drop.

## Dependencies

| Upstream | Use |
|----------|-----|
| `services/assessment.py` | Resolve assessment + findings payload |
| `core/findings.py` | Finding shape, fingerprints |
| `result_policy` / `evidence-policy` | Status and redaction rules |
| Phase 4 `attack_paths.py` | Template narratives; Phase 6 **graphs** relationships between findings, not new offensive content |

## Security & safety

- **No scanning:** Risk build must not call `run_assessment`, static runner, or outbound HTTP.
- **No secret replay:** Risk output uses the same redaction rules as evidence export.
- **Defensive framing:** Attack-path and correlation docs describe **blast radius and fix order**, not reproduction recipes.

## Related docs

| Topic | Doc |
|-------|-----|
| Scoring model | `docs/security/risk-scoring.md` |
| Confidence | `docs/security/finding-confidence.md` |
| Correlation | `docs/security/finding-correlation.md` |
| Duplicates | `docs/security/duplicate-detection.md` |
| Paths | `docs/security/attack-path-analysis.md` |
| Fix queue | `docs/security/remediation-priority.md` |