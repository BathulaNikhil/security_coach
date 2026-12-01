# Control intelligence (Phase 5)

Extension metadata over **checklist-70** + **WSTG-136**. Source catalogs are not rewritten. Bundled snapshot: `src/security_coach/data/control-intelligence.json` (rebuilt from live catalogs when incomplete).

## Model (`ControlIntelligence`)

| Field | Role |
|-------|------|
| `control_id` | `checklist.<N>` or `wstg.<WSTG-…>` |
| `source_catalog` / `source_reference` | `checklist-70` or `wstg-136` |
| `dynamic_check_references` | Probe IDs from `check-map.json` |
| `static_rule_references` | Rule IDs from `static/rules.py` `control_ids` |
| `manual_procedure_reference` | Catalog ref for guided manual work |
| `evidence_requirements` | Per-control pass/fail/N/A policy blob |
| `automation_level` | Honest automation classification (below) |
| `mapping_confidence` | Best confidence across linked probes/rules |
| `limitations` | Human-readable caveats (always present) |

Build path: `core/control_intelligence.py` → `build_control_intelligence()` / `ensure_control_intelligence_file()`.

## Automation levels

Derived from probe + static mapping confidences (`_classify`):

| Level | When |
|-------|------|
| **AUTOMATED** | Best mapping confidence is **DIRECT** |
| **PARTIAL** | Best is **PARTIAL** or **INDIRECT** |
| **UNSUPPORTED** | Best is **UNSUPPORTED** but probes/rules are still linked |
| **MANUAL** | No mappings, or no automated path |

**AUTOMATED ≠ full control coverage.** At least one DIRECT mapping can produce control-specific evidence; it does not exhaust the control intent (see per-control `limitations`).

## Mapping confidence

Rank (best wins): `DIRECT` < `PARTIAL` < `INDIRECT` < `UNSUPPORTED`.

- Dynamic: per-probe `confidence` in `check-map.json`
- Static: per-rule `mapping_confidence` in `static/rules.py`

Probe/rule mapping alone does **not** upgrade a control to AUTOMATED unless confidence is DIRECT.

## Live counts (`control-intelligence.json`, v1)

| Metric | Count |
|--------|------:|
| Total controls | **206** |
| AUTOMATED | **36** (~17.5%) |
| PARTIAL | **15** |
| MANUAL | **153** |
| UNSUPPORTED | **2** |
| Mapping DIRECT | **36** |
| Mapping PARTIAL | **13** |
| Mapping INDIRECT | **2** |
| Mapping UNSUPPORTED | **155** |

206 catalog entries are **not** 206 automated controls. Treat breakdown as honesty metrics.

## CLI / API

```bash
# Full intelligence record for one control
security-coach catalog show checklist.12
security-coach catalog show wstg.WSTG-CONF-02

# Policy slice only (MCP: security_coach_get_control_evidence_policy)
```

MCP `security_coach_get_control` returns intelligence plus legacy fix guidance when available.

## Evaluation hook

Per-control rollup: `core/control_evaluator.py` uses intelligence + findings. Assessment badge status stays separate from `control_result` per control.