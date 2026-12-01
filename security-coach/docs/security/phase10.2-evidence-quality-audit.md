# Phase 10.2 — Evidence Quality, False-Negative Review & Detection Calibration

**Date:** 2026-12-01  
**Package:** security-coach **0.8.0**  
**Baseline tests:** 191  
**Final tests:** **204 passed**  
**Classification:** `ACCURACY_REVIEW_COMPLETE_WITH_LIMITATIONS`

## Audit methodology

1. Inventory live dynamic registry (**40** probes) and static rule registry via source under `src/security_coach/checks/`, `dynamic/`, `static/`, `core/`, `risk/`, `verification/`.
2. Independent read-only reviews: dynamic evidence logic, static analyzers + outcome policy, catalog mapping honesty.
3. Confirm defects with fixture/mock HTTP reproduction (no live third-party exploit attempts).
4. Fix **only** demonstrated defects; add regression tests; regenerate `control-intelligence.json` from live maps.
5. Full pytest + catalog/prompt/CLI/MCP/packaging smoke.

Phase 10.1 SPA soft-404 fix for `recon.sensitive_paths` was treated as the reference pattern for status-only authz/API probes.

## Checks reviewed

### Dynamic (40)

`api.*` (6), `auth.*` / `sess.*` (6), `authz.*` (3), `config.*` (3), `cookies.flags`, `crypt.mixed_content_hint`, `errh.stack_trace_leak`, `exposure.*` (3), `headers.*` (8), `recon.*` (4), `transport.*` (3).

### Static

Python AST rules, JS/Java heuristics, taint co-occurrence, secrets, config hygiene, dependency manifests + offline SCA.

### Shared policy / catalog

`result_policy.py`, `core/evaluation.py`, `data/check-map.json`, `static/rules.py`, WSTG-136 / Checklist-70 catalogs (source catalogs **not** rewritten).

## Evidence audit matrix (summary)

| check_id | outcome | evidence | confidence | severity | limitation | recommended_action |
|----------|---------|----------|------------|----------|------------|-------------------|
| recon.sensitive_paths | PASS/FAIL/MANUAL | SPA baseline + markers | DIRECT (CONF-03) | HIGH on FAIL | Fixed path catalog | Keep (Phase 10.1) |
| authz.vertical_admin | was PASS on 404 | status only | was DIRECT | CRITICAL | SPA soft-404 FN | **Fixed** → MANUAL on 404/HTML |
| authz.horizontal_idor | was PASS on 404 | status only | was DIRECT | CRITICAL | 404≠denied | **Fixed** |
| authz.unauth_protected | FAIL on SPA 200 | status only | was DIRECT | HIGH | SPA FP | **Fixed** |
| api.auth_required | FAIL on SPA 200 | status only | was DIRECT | HIGH | SPA FP | **Fixed** |
| recon.metafiles | PASS if robots.ok | status | PARTIAL | INFO | 404 was PASS | **Fixed** → NA |
| exposure.env | PASS on odd status | status | DIRECT | INFO | ambiguous≠secure | **Fixed** → NA |
| errh.stack_trace_leak | PASS no markers | body sample | PARTIAL | INFO | single path | Evidence limitation note |
| auth.login_success | PASS on bare 200 | status | PARTIAL | INFO | HTML 200≠login | **Fixed** require cookie/token |
| static.deps.advisory_match | silent on clean | none | PARTIAL | — | no-match≠secure | **Fixed** emit NOT_AFFECTED MANUAL |
| static.deps.none | NA missing reviewer | manifests=[] | INDIRECT | INFO | policy violation | **Fixed** |
| static.* snippet_redacted | raw source | snippet | — | — | misnamed | **Fixed** redact helper |
| static.taint.* | FAIL HIGH | LOW conf | INDIRECT | was HIGH | overclaim | **Fixed** MEDIUM |
| WSTG-INPV-* static | invalid IDs | — | — | — | not in catalog | **Fixed** → INJT-* |

Full per-check narrative retained in agent audit notes; table above lists **confirmed** action items.

## Confirmed defects

1. Authz/API **status-only** conclusions (SPA soft-404 class) — false PASS/FAIL.
2. `recon.metafiles` PASS without robots.txt **200**.
3. `exposure.env` PASS on ambiguous non-(401–405/200) statuses.
4. `auth.login_success` treating bare HTTP 200 as authenticated.
5. Offline SCA pack path pointed at project-root `/data` (missing) instead of bundled `security_coach/data`.
6. SCA clean scan returned **no finding** (silent “secure”).
7. `static.deps.none` N/A lacked policy-required justification/reviewer fields.
8. `snippet_redacted` stored raw source spans.
9. Taint heuristic emitted **HIGH** severity with **LOW** confidence.
10. Invalid static WSTG IDs `WSTG-INPV-*`; secret rule mapped to Weak TLS (`CRYP-01`).
11. Overclaimed check-map WSTG links (CRYP-03 / CONF-04 / INFO-05 / APIT-01 / APIT-02).

## False-positive candidates (reviewed)

- SPA HTML 200 on admin/API paths → was FAIL for authz/api (**fixed** → MANUAL).
- Presence-only header PASSes (Referrer-Policy, Permissions-Policy, COOP, CORP) — **documented limitation**, not changed (presence is intentional probe scope).
- `recon.fingerprint` FAIL on Server header — INFO severity; informational disclosure, not CVE claim.

## Potential false-negative scenarios (remaining)

- Authz still cannot prove full role matrices; single configured URL/object only.
- `errh.stack_trace_leak` samples one nonsense path; API/5xx surfaces not probed.
- `cookies.flags` / CORS on document `/` may miss login-only or API-only surfaces → NA, not PASS.
- Offline SCA pack is demo breadth — NOT_AFFECTED ≠ secure.
- Heuristic static findings remain unconfirmed (explicit `confirmed: False` / LOW–MEDIUM confidence).

## Changes implemented

- Shared `classify_access_response()` in `checks/eval_policy.py`.
- Authz + `api.auth_required` use SPA baseline fingerprints; 404/HTML soft-404 → MANUAL; JSON/non-HTML 200 → FAIL.
- Metafiles / exposure.env / login auth-proof / SCA pack path / NOT_AFFECTED emission / deps.none evidence / snippet redaction / taint severity.
- check-map mapping honesty (remove overclaimed WSTG IDs; PARTIAL + manual confirmation for narrow authz/api probes).
- Static rules: `WSTG-INJT-*`, secrets/config WSTG overclaim removed; fixture paths → `tests/fixtures/...`.
- Regenerated `control-intelligence.json`.

## Tests added

`tests/unit/test_phase102_evidence_quality.py` — classification unit tests, SPA authz/API MANUAL, IDOR JSON FAIL, metafiles NA, SCA NOT_AFFECTED, deps.none policy, snippet redaction, taint severity, mapping assertions.

Fixtures under `tests/fixtures/evidence_quality/` and expanded `static_safe/` + `static_vuln/package-lock.json` / `SqlDemo.java`.

## Mapping corrections

| Probe / rule | Change |
|--------------|--------|
| transport.https | Drop WSTG-CRYP-03 |
| cookies.flags | Drop WSTG-CRYP-03 |
| exposure.env | Drop WSTG-INFO-05 |
| recon.sensitive_paths | Keep CONF-03 only |
| api.cors_credentialed | Drop WSTG-APIT-01 |
| authz.horizontal_idor | Drop APIT-02; PARTIAL + manual |
| authz.vertical_admin | Drop APIT-04; PARTIAL + manual |
| authz.unauth_protected | PARTIAL + manual |
| api.auth_required | PARTIAL + manual |
| static.python.* | INPV → INJT |
| static.secret.hardcoded | Remove wstg.WSTG-CRYP-01 |

Source Checklist-70 / WSTG-136 JSON catalogs unchanged. No invented WSTG IDs.

Post-regen honesty (control-intelligence):

- AUTOMATED **24** / PARTIAL **26** / MANUAL **154** / UNSUPPORTED **2** (206 total)

## PASS/FAIL/MANUAL/BLOCKED policy changes

- No automatic PASS from missing robots.txt or ambiguous `/.env` statuses (→ **N/A** with justification).
- Authz/API: **MANUAL** when evidence is SPA soft-404 / HTML-unconfirmed / bare 404.
- Login: require Set-Cookie or JSON token proof (no PASS on bare 200).
- SCA: clean offline match → **MANUAL** + `NOT_AFFECTED` (not PASS).
- `result_policy`: accept `automated_applicability` for engine-emitted N/A without human reviewer.
- Authorization, SSRF/scope, timeout, rate-limit, and repository non-execution protections **unchanged**.

## Remaining limitations

- Not all 206 controls are automated; majority remain MANUAL.
- Probe PASS ≠ full WSTG case closure (rollup still best-confidence; overclaim reduced by removing excess DIRECT links).
- Dynamic checks sample bounded paths/methods only.
- Static analysis is heuristic — no claim of confirmed exploitability.
- No live third-party re-assessment in this phase (fixture-backed only).

## Final validation results

| Gate | Result |
|------|--------|
| Focused + full pytest | **204 passed** (baseline 191; +13 Phase 10.2 regressions) |
| Ruff (`src/security_coach` + new tests) | All checks passed |
| Catalog validate | ok — 206 controls, 40 probes; DIRECT 18 / PARTIAL 13 / INDIRECT 6 / UNSUPPORTED 3 |
| Prompt registry | 13 prompts; library 1.0.0; required-arg validation ok |
| CLI smoke | `--help` + `catalog validate` ok; package `__version__` 0.8.0 |
| MCP import | ok |
| Packaging smoke | importable; note: installed `importlib.metadata` may still report older dist metadata in some editable installs — source `pyproject.toml` is 0.8.0 |

**Secure takeaway:** Treat probe PASS as evidence for that probe’s narrow claim only — especially after SPA soft-404 calibration — and keep MANUAL/PARTIAL WSTG rows open until a human closes them with fresh evidence.
