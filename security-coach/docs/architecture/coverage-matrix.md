# Coverage matrix (verified through Phase 4)

For **automation classification** (AUTOMATED / PARTIAL / MANUAL / UNSUPPORTED) and per-control mapping confidence, use Phase 5 [control intelligence](./control-intelligence.md) and `security-coach coverage --json`. The table below is the legacy implementation matrix view (probes + rules linked), not “206 automated.”

| Metric | Count |
|--------|------:|
| Total controls | **206** |
| Validated controls (`catalog validate`) | **206** |
| Checklist-70 | 70 |
| WSTG-136 | 136 |
| Dynamic probe plugins | **40** |
| Probe registry | `dynamic/registry.py` (40 descriptors) |
| Automated dynamic mappings (probes in check-map) | **40** |
| Checklist with ≥1 auto mapping | **14** |
| Checklist manual-only | **56** |
| WSTG with ≥1 auto mapping | **32** |
| WSTG manual-only | **104** |
| Automated static mappings (in check-map) | **0** |
| Static rule registry | **23** rules (`static/rules.py`) |
| Static profiles quick / standard / comprehensive | **3 / 18 / 23** rule IDs |
| Remediation entries | **40** |
| Missing remediations | **0** |
| Mapping DIRECT | **22** |
| Mapping PARTIAL | **9** |
| Mapping INDIRECT | **6** |
| Mapping UNSUPPORTED | **3** |
| Profile `quick` (dynamic) | **13** probes |
| Profile `standard` (dynamic) | **31** probes |
| Profile `comprehensive` (dynamic, default) | **all 40** probes |
| Tests | **127 passed** (102 through Phase 4; +Phase 5 intelligence) |
| Control automation (Phase 5) | AUTOMATED **36** / PARTIAL **15** / MANUAL **153** / UNSUPPORTED **2** |

## Static rules note (Phase 3)

- Engine: `static/engine.py` + `rules.py` + `parsers/` + analyzers (`python_security`, `javascript_security`, `java_security`, `dataflow`, `dependency_sca`, plus secrets/config/manifests).
- Offline SCA pack: `data/advisories-offline.json` (demo set — not complete CVE coverage).
- Never executes repo code; fingerprints ignore line numbers; taint is intra-file with `confirmed=False`.
- Languages: Python (AST), JS/TS (lite), Java (lite).
- **Not** full SAST / production-ready coverage of the 206. Static check-map mappings remain **0**; the **206** control totals above are unchanged.

## Profiles + registry (dynamic)

- Registry: `src/security_coach/dynamic/registry.py` — deterministic metadata for every dynamic check.
- Profiles: `src/security_coach/dynamic/profiles.py` — `quick` ⊂ `standard` ⊂ `comprehensive`.
- Default CLI/runner profile is **`comprehensive`** so the full probe set is preserved unless narrowed.

## Evaluation policy (control PASS)

| Confidence | Independent PASS? |
|------------|-------------------|
| DIRECT | Yes, with evidence |
| PARTIAL | Only if control policy sets `sufficient_evidence` |
| INDIRECT | Never independently |
| UNSUPPORTED | Never establishes PASS or FAIL |

Multi-probe controls require **independent** evidence per contributing PASS probe.

## Comparison policy

Missing findings in a later run are **`absent_not_resolved`**, never counted as resolved.

Regenerate / verify:

```bash
security-coach catalog validate
security-coach coverage
pytest -q
```
