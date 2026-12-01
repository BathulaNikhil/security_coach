# Coverage reporting (Phase 5)

Multi-axis report: `services/coverage_report.py` → `build_coverage_report()`.

**Do not** collapse axes A–I into one “coverage %”. The legacy implementation matrix (`catalog_matrix`) remains available via `matrix` / `--write`.

## Axes

| Key | Name | Contents |
|-----|------|----------|
| **A** | `A_catalog_completeness` | 70 + 136 = 206, validate flag |
| **B** | `B_dynamic_automation` | Controls with dynamic refs; DIRECT-automated via probes |
| **C** | `C_static_automation` | Controls with static rule refs; DIRECT via static |
| **D** | `D_manual_assessment_readiness` | MANUAL/PARTIAL with `manual_procedure_reference` |
| **E** | `E_combined_assessment_capability` | Automation level totals (not summable “covered”) |
| **F** | `F_evidence_quality` | Stale/missing/indirect policy summary |
| **G** | `G_mapping_confidence` | Per-control best confidence + audit summary |
| **H** | `H_remediation_completeness` | Controls with remediation refs |
| **I** | `I_verification_readiness` | Controls with verification requirements |

Top-level `automation_classification` mirrors intelligence breakdown (AUTOMATED / PARTIAL / MANUAL / UNSUPPORTED).

With `--assessment-id`, adds `assessment` block: assessed vs pending controls, insufficient evidence, stale Pass evidence, applicability counts — via `evaluate_all_controls`.

## CLI

```bash
# Human summary + hint; full JSON with --json
security-coach coverage
security-coach coverage --json

# Tie to a stored assessment
security-coach coverage --assessment-id <id> --json

# Optional legacy COVERAGE.md from implementation matrix
security-coach coverage --write COVERAGE.md

# Groupings (one at a time)
security-coach coverage --by-category --json
security-coach coverage --by-stack --json
security-coach coverage --by-engine --json
```

MCP equivalents:

- `security_coach_get_control_coverage` — full report (`assessment_id` optional)
- `security_coach_get_coverage_breakdown` — `by`: `category` \| `stack` \| `engine` \| `source_catalog` \| `automation` \| `severity`

Legacy Phase 4: `security_coach_get_coverage` → implementation matrix or `build_assessment_coverage` (not the A–I report).