# Security Coach 0.8.1 Beta RC1 — Full Product Audit

**Verdict:** `PASS_WITH_LIMITATIONS`

**Source reviewed:** `f6d4379253eb5a79df908bdc64be069d8a57e29c` (`v0.8.1-rc1`) — **tag preserved; not moved**  
**Post-fix follow-up:** AUD-01…AUD-07 safe hardenings prepared as a **new** commit candidate (not yet committed at report update)  
**Profile:** standard product + security boundary audit  
**Live external targets:** not run (no operator lab authorization)

---

## Executive answer

Security Coach **0.8.1 is genuinely usable as a controlled Beta** for:

- Local **static repo** assessment (standard/comprehensive profiles)
- **Mock/fixture** dynamic assessments and gated auth/API/injection/browser-HTTP paths
- Catalog honesty, remediation **isolated** apply, verification/risk/reporting on stored assessments
- CLI + MCP (94 tools) with shared AssessmentService for most URL flows

It is **not** a substitute for a human pentest, commercial SAST, or proven live-lab coverage. Treat automation honesty (**25/45/134/2**) and fixture evidence as the truth—not phase completion narratives alone.

---

## Gates (actual)

| Gate | Baseline (RC1 tag) | After safe fixes (follow-up validation) |
|------|--------------------|----------------------------------------|
| pytest `tests/unit` | **347 passed** | **352 passed** (+5 audit tests) |
| Ruff E9/F63/F7/F82/F401/F841 | passed | passed |
| Catalog | 206 / probes **71** | same; control IDs unchanged |
| Feasibility honesty | **25/45/134/2** | same; `package_version` metadata **0.8.1** |
| Schema | **v10** | **v10** (no migration change) |
| Compatibility | — | No schema bump; MCP tools keep names; new optional kwargs only |

### Follow-up verification (AUD-01…07)

| ID | Check | Result |
|----|-------|--------|
| AUD-01 | `probe_url_tool` / `score_http_basics_tool` omit auth → `authorization_required`; `allow_private` default `False` | PASS |
| AUD-02 | `security_coach_browser_inspect` omit auth → deny; `allow_private` default `False` | PASS |
| AUD-03 | `automation_breakdown()` == row Counter **25/45/134/2**; CI header PARTIAL/MANUAL corrected | PASS |
| AUD-04 | `PROBE_CATEGORIES` contains `"browser"` once | PASS |
| AUD-05 | feasibility `package_version` == `0.8.1` | PASS |
| AUD-06 | `_redact_tree` redacts AWS-like values in nested export payload | PASS |
| AUD-07 | comprehensive assess-repo on `static_vuln` emits `static.java.sql_injection` | PASS |

---

## Feature inventory (consolidated)

Classification key: **WORKING** = exercised by tests or clear non-stub path with fixtures · **PARTIAL** = real code but gaps/defaults/asymmetry · **NOT_VERIFIED** = implemented, no adequate tests/lab · **NOT_IMPLEMENTED** = absent · **BROKEN** = incorrect vs stated contract (fixed items noted).

| Capability | Class | Evidence |
|------------|-------|----------|
| Catalog 206 + validate | WORKING | `validate_catalogs` ok |
| Probe registry 71 | WORKING | bijection with check-map |
| Honesty axes / coverage report | WORKING | `metric_axes`; post-fix `automation_breakdown` matches rows |
| assess-repo static | WORKING | fixtures + 347/352 tests |
| profile=quick | PARTIAL | omits injection (documented) |
| assess URL (mock) | WORKING | ThreadingHTTPServer tests |
| assess URL (live) | NOT_VERIFIED | Phase24 S3 PARTIAL |
| Attestation MCP assess/verify | WORKING | deny on omit |
| Attestation CLI omit soft | PARTIAL | by design footgun |
| MCP probe_url / score_http / browser_inspect | WORKING* | *was BROKEN (no auth); **fixed** this audit |
| allow_private=False | WORKING | `test_phase2_safety` |
| Auth gates / authz config | WORKING (fixtures) | Phase14; live NOT_VERIFIED |
| OpenAPI inventory | WORKING | phase15 + phase24 S5 |
| OpenAPI live probes | PARTIAL | needs `allow_api_probes` |
| Injection / busl | WORKING (mock) | phase16 |
| Browser HTTP DOM | WORKING | phase17 |
| Browser Playwright | NOT_VERIFIED | no tests; S6 SKIP |
| Evidence evaluator (absence≠pass) | WORKING | phase5/22/24 X-honesty |
| Risk scoring | WORKING | phase6 |
| Verification / scenario replay | WORKING (units) | phase7/18 |
| Remediation generate/patch | WORKING | phase19 |
| Isolated apply ≠ FIXED | WORKING | phase20/22/24 S7 |
| Export JSON redaction | WORKING* | *was PARTIAL; **fixed** `_redact_tree` |
| Beta feedback/support | WORKING | phase23 |
| doctor / db backup | WORKING | phase8/24 |
| busl/doctor/beta MCP | NOT_IMPLEMENTED | CLI-only |
| OS sandbox workspace | NOT_IMPLEMENTED | directory_copy only |

\*After audit safe fixes in working tree.

---

## Prioritized findings register

| ID | Sev | Status | Summary | Impact | Fix / disposition |
|----|-----|--------|---------|--------|-------------------|
| AUD-01 | High | **Fixed (local)** | MCP `probe_url_tool` / `score_http_basics_tool` lacked attestation; default `allow_private=True` | Agent SSRF/recon on RFC1918 | Require `authorization_confirmed`; default `allow_private=False` |
| AUD-02 | High | **Fixed (local)** | `security_coach_browser_inspect` forced private allow, no attestation | Same | Attestation + `allow_private` default false |
| AUD-03 | Med | **Fixed (local)** | Stale CI `automation_breakdown` header (42/137 vs 45/134) | Misleading honesty API | Recompute from rows; refresh header |
| AUD-04 | Low | **Fixed (local)** | Duplicate `"browser"` in `PROBE_CATEGORIES` | Cosmetic | Removed dup |
| AUD-05 | Low | **Fixed (local)** | Feasibility `package_version` 0.8.0 | Metadata drift | Bumped to 0.8.1 |
| AUD-06 | Med | **Fixed (local)** | `export_assessment` JSON unredacted | Secret leakage via export | `_redact_tree` on JSON export |
| AUD-07 | Med | **Fixed (local)** | Java `SqlDemo.java` FN (assignment-only) | Overstated Java coverage | Fixture uses `.execute(...+` |
| LIM-01 | — | Open | Live URL/auth/browser not lab-validated | Cannot claim field readiness | Operator lab + harness |
| LIM-02 | — | Open | Playwright untested | Optional path risk | Add gated tests |
| LIM-03 | — | Open | Missing vuln fixtures for several static rules | Undermeasured FN | Add fixtures |
| LIM-04 | — | Open | Workspace not OS sandbox | Patch isolation honesty | Documented |
| LIM-05 | — | Open | CLI vs MCP attestation asymmetry | Automation footguns | Keep documented |
| DEBT-01 | — | Open | Monolithic `cli.py` / `mcp/server.py` | Maintainability | Split modules |
| DEBT-02 | — | Open | Stale architecture docs (40 probes / schema v4) | Operator confusion | Doc refresh |
| NV-01 | — | Needs validation | Large-repo / large-OpenAPI performance | Ops risk | Load test plan |

---

## Security boundaries (summary)

| Boundary | Assessment |
|----------|------------|
| Scope / SSRF / redirect pin | WORKING in engine |
| Workspace UUID jail / symlink reject | WORKING (copy model) |
| Static/dynamic no repo code exec | WORKING |
| Secrets on get_finding/evidence | WORKING |
| Network MCP helpers | **Hardened this audit** |
| Creds in findings DB | WORKING (not persisted) |

---

## Detection / FP-FN (fixtures)

| Case | Result |
|------|--------|
| `static_vuln` vs `static_safe` | Safe: 0 SQL/cmd FAILs; vuln: multi-hit SQL/cmd/xss/secrets/taint |
| sql_lab demos | Vuln FAIL / secure clean (standard) |
| Java SqlDemo | Detected under comprehensive after fixture fix |
| quick profile | Can look “clean” while skipping SQLi — documented PARTIAL |

---

## Architecture

CLI + MCP → AssessmentService (most URL) / some CLI bypasses for repo/status → dynamic `checks/*` + static analyzers → SQLite **v10** + legacy assessment blob. Catalog honesty and feasibility are separate axes from validated assessment coverage.

Independent subagent reviews consolidated: [CLI/MCP inventory](454b14f5-0641-47e3-8c5e-48da53809fb2), [security boundaries](a8a6329e-a956-4b1c-82ff-583699cd6ad1), [workflows/detection](011898c8-d5aa-4aa5-99a3-c5693ee1b874), [catalog/debt](df937619-25e3-451f-b5ea-5935b5c33cfa).

---

## Usability as controlled Beta

**Yes, with limitations:** suitable for authorized operators assessing **owned** apps via fixtures first, then operator-gated labs; strong honesty posture on FIXED/SECURED/absence; MCP should use explicit `authorization_confirmed=true`.

**Not ready for:** unattended MCP agents without attestation hygiene (improved but still needs operator discipline), claiming live pentest equivalence, or marketing “206 automated.”

---

## Explicit non-actions

- No commit / push / tag / PyPI / GitHub Release / deploy  
- No fabricated live validation / human sign-off  
- Catalog control IDs unchanged  
- Safeguards strengthened, not weakened  

Local fixes remain in the working tree pending a separate approval to commit.
