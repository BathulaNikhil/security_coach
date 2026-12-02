# Baseline findings — before safe fixes (Phase product audit)

**Source:** `f6d4379253eb5a79df908bdc64be069d8a57e29c` / `v0.8.1-rc1`  
**Gates at baseline:** 347 passed · ruff ok · catalog 206/71 · feasibility 25/45/134/2 · schema 10

## Confirmed defects (will fix if safe)

| ID | Sev | Summary |
|----|-----|---------|
| AUD-01 | High | MCP `probe_url_tool` / `score_http_basics_tool` perform network I/O without `authorization_confirmed` |
| AUD-02 | High | MCP `security_coach_browser_inspect` hardcodes `private_targets_allowed(True)` and lacks attestation |
| AUD-03 | Med | `automation_breakdown()` returns stale CI header (42/137) vs live rows (45/134) |
| AUD-04 | Low | `PROBE_CATEGORIES` lists `"browser"` twice |
| AUD-05 | Low | `automation-feasibility.json` `package_version` still `0.8.0` |
| AUD-06 | Med | `export_assessment` JSON path skips `_redact_tree` |

## Confirmed limitations (not code defects)

| ID | Summary |
|----|---------|
| LIM-01 | Live URL/auth/browser not validated without operator lab |
| LIM-02 | Playwright path NOT_VERIFIED (no unit tests) |
| LIM-03 | Several static rules lack vuln fixtures; Java SqlDemo FN |
| LIM-04 | Workspace = directory_copy not OS sandbox |
| LIM-05 | CLI soft attestation vs MCP deny-by-default (documented asymmetry) |
| LIM-06 | Only ~25/206 AUTOMATED by honesty design |

## Deferred / needs validation

| ID | Summary |
|----|---------|
| NV-01 | Performance under large repos / OpenAPI (not load-tested this run) |
| NV-02 | DNS rebinding beyond per-hop pin (design mitigates; no lab) |
