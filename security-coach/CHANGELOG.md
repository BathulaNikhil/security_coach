# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed (Product audit follow-up — pending commit; does not rewrite `v0.8.1-rc1`)

- **AUD-01 / AUD-02:** MCP `probe_url_tool`, `score_http_basics_tool`, and `security_coach_browser_inspect` require `authorization_confirmed`; default `allow_private=false` (browser no longer hardcodes private allow).
- **AUD-03:** `automation_breakdown()` recomputes from control rows; stale CI header refreshed to **25/45/134/2**.
- **AUD-04:** Removed duplicate `"browser"` entry in `PROBE_CATEGORIES`.
- **AUD-05:** `automation-feasibility.json` `package_version` → **0.8.1**.
- **AUD-06:** `AssessmentService.export_assessment` JSON path applies `_redact_tree`.
- **AUD-07:** Java `SqlDemo` fixture uses `.execute(...+` so comprehensive profile detects `static.java.sql_injection`.
- Tests: `tests/unit/test_product_audit_hardening.py`; docs: `PRODUCT_AUDIT_0.8.1.md` / baseline.

## [0.8.1] — 2026-12-01 (Beta hardening — not PyPI-published by default)

### Added (Phase 25)

- Coverage report `metric_axes`: theoretical_feasibility / implemented_probes / automation_classification / validated_assessment_coverage.
- Static profile `profile_limitations` metadata on repo assessments; clearer CLI `--profile` help.
- SQL fixtures expanded (execute/executemany/assignment-only/secure bound params); Phase 25 regression tests.
- Operator-gated `scripts/live_lab_harness.py` (URL / auth / OpenAPI / Playwright / repo).

### Changed (Phase 25)

- Python SQL static rule: executemany sinks, assignment-only LOW confidence, skip bound-parameter execute.
- Workspace create: richer `isolation_claims`, source fingerprint integrity after copy (still directory_copy, not OS sandbox).
- Package / MCP / `__version__` → **0.8.1**; KI register + 0.8.1 backlog updated.

### Added (Phase 17)

- Opt-in browser/HTTP-DOM engine (`security_coach.browser`) with scope-safe discovery.
- Probes: `browser.discovery`, `dom_xss_marker`, `html_injection`, `storage_keys`, `postmessage`, `csp_effective`, `sourcemap_exposure`, `open_redirect`.
- Optional extra `security-coach[browser]` (Playwright) for live storage key listing.
- CLI `browser discover|inspect`; assess `--allow-browser` / `--prefer-playwright`.
- MCP `security_coach_browser_inspect`.
- SQLite migration v7 `browser_assessments`.
- Docs: `PHASE17_*` and browser security guides.
- Tests: `test_phase17_browser.py`.

### Changed (Phase 17)

- Live honesty **25 / 42 / 137 / 2**; probes **68**.
- PARTIAL promotions: `WSTG-CLNT-03/04/10/11` (+ deepen CLNT-01).

### Added (Phase 16)

- Safe injection discovery/scenarios (`security_coach.injection`) and probes `inj.*`.
- Policy-driven business-logic engine (`security_coach.business_logic`) and probes `busl.*`.
- Static `static.python.ssti`; corrected SQL/command/path/SSRF control mappings.
- CLI `inject discover`, `busl policy`; MCP `security_coach_discover_inputs`.
- SQLite migration v6 `scenario_runs`.
- Docs: `PHASE16_*`, injection/business-logic guides.
- Tests: `test_phase16_injection_busl.py`.

### Changed (Phase 16)

- Live honesty **25 / 38 / 141 / 2**; probes **60**.
- Demoted false PARTIAL on `WSTG-INJT-05` / `WSTG-INJT-12` (mapping correction).

### Added (Phase 15)

- OpenAPI 3.x JSON ingest with external `$ref` rejection (`security_coach.openapi`).
- Schema-driven probes: inventory, auth enforcement, BOLA, BFLA, excess exposure, schema input, gated safe write.
- CLI `openapi validate|inventory`; assess `--openapi` / `--allow-api-write-tests`.
- MCP `security_coach_openapi_inventory`.
- SQLite migration v5 `api_specs` metadata table.
- Docs: `PHASE15_API_SECURITY.md`, OpenAPI/write-safety guides.
- Tests: `test_phase15_openapi_api.py`.

### Changed (Phase 15)

- Live honesty **25 / 31 / 148 / 2** after APIT-02/03/04 PARTIAL mappings.

### Added (Phase 14)

- Authenticated testing gates: `--confirm-test-accounts` / `authorized_test_accounts`.
- Identity model (`auth_identities.py`) with secret-safe evidence refs.
- Probes: `auth.failed_login_once`, `auth.error_disclosure`, `sess.session_rotation`, `authz.tenant_isolation`.
- CLI `auth-prereq`; MCP `security_coach_auth_prerequisites`.
- Docs under `docs/automation/PHASE14_*.md` and related auth guides.
- Regression: `tests/unit/test_phase14_authenticated_testing.py`.

### Changed (Phase 14)

- Live honesty **25 / 28 / 151 / 2** after PARTIAL mappings for ATHN-01, ATHN-04, SESS-01.
- Horizontal/vertical authz evidence includes identity refs + ownership markers.

### Added (Phase 13)

- Deeper dynamic evaluators: HSTS directives, Referrer-Policy, Permissions-Policy, COOP/CORP/COEP, Cache-Control, cookie prefixes/purpose.
- `headers.coep` probe (missing → N/A).
- TLS evidence: negotiated version/cipher, SAN, explicit tested/not_tested limitations.
- `docs/automation/PHASE13_DYNAMIC_AUTOMATION.md`.
- Regression tests: `tests/unit/test_phase13_dynamic_automation.py`.

### Changed (Phase 13)

- Live honesty **25 / 25 / 154 / 2** after validating `wstg.WSTG-CONF-06` AUTOMATED (directive-level HSTS).
- Recon fingerprints carry confidence; bounded sensitive-path catalog expanded (still non-crawling).
- SPA soft-404 baseline preserved for admin-like paths.

### Planned

- Orchestrator-approved PyPI / TestPyPI publish and git tag (not performed by CI).
- Optional PEP 440 prerelease identifier `0.8.0rc1` if publish policy requires it (package currently remains `0.8.0` Beta per `docs/release/VERSIONING.md`).

## [0.8.0] — 2026-12-01 (Beta / RC1 candidate — not PyPI-published by default)

**Package:** `0.8.0` Beta in `pyproject.toml` · MCP `VERSION` **0.8.0** · SQLite schema **v4** · `risk-v1`.

Phase 8 is **release engineering and defensive hardening** around the Phase 1–7 engine — not a claim that all 206 controls are automated, not continuous monitoring, not full commercial SAST.

### Added (Phase 8)

- `SECURITY_COACH_*` configuration module (`config.py`) with optional JSON config file, `security-coach config`, and public dict output (no secrets).
- `security-coach doctor` — catalog validation, config errors, DB integrity summary, package version from metadata.
- `security_coach.backup` + CLI `db backup` / `db restore` / `db integrity` (SQLite backup API + PRAGMA checks; Windows-safe closes).
- Stderr logging bootstrap for MCP (`logging_setup.py`) with secret redaction formatter.
- Release docs: `docs/release/RELEASE_CHECKLIST.md`, `docs/release/VERSIONING.md`, `docs/security/security-audit-phase8.md`.
- Operator docs: `docs/operations/backup-restore.md`, `docs/examples/workflows.md` (workflows A–J).
- Examples: `examples/config.example.env`, `examples/config.example.json`, `examples/mcp-client.example.json`.
- Phase 8 unit tests: config/logging/backup/package-data + migration upgrade preservation.

### Changed (Phase 8)

- Package version aligned to **0.8.0**; MCP `VERSION` and `__init__.__version__` match.
- Installed-wheel default DB path: `~/.security-coach/assessments.db` (checkout keeps `<repo>/var/`).
- Config precedence: CLI args → env → config file → defaults.
- CI: Python 3.10–3.12 matrix, ruff syntax gates, build + clean-wheel install smoke, doctor/config.

### Fixed

- Argparse `--help` crash from unescaped `%` in coverage help string.
- SQLite backup/restore file locks on Windows (explicit connection close).
- Historical package/MCP version drift; unsafe CWD-only DB default for wheels.
- `recon.sensitive_paths` SPA soft-404 false positive: admin-like paths that return the same HTML shell as `/` + canary are no longer FAIL (Phase 10.1).
- Authz/API status-only SPA soft-404 misleading PASS/FAIL; metafiles/env ambiguous PASS; login bare-200; SCA silent clean / pack path; snippet redaction; taint severity vs confidence (Phase 10.2).
- Wheel/sdist packaging boundary, Ann Accounting artifact removal, MANIFEST.in for OSS sdist (Phase 10.3).

### Added (Phases 9–10.3 — included in this 0.8.0 line)

- **Prompt Library 1.0.0** (`security_coach.promptlib`): 13 coaching prompts; MCP handlers delegate to builders.
- Phase 9 / 9.1 repository hygiene and archive layout (`docs/archive/`, `docs/repository/`).
- Phase 10.1–10.2 evidence-quality calibration docs and regressions.
- Phase 10.3 production packaging audit; CI wheel leak checks + prompt registry validation.

### Security

- Defensive self-review in `docs/security/security-audit-phase8.md` (H1, M1–M4, L1–L3).
- Backup/restore docs warn on sensitive SQLite payloads and filesystem permissions.
- Config files reject credential-shaped keys.
- Evidence/outcome honesty: no PASS from missing robots / ambiguous `/.env`; SPA soft-404 → MANUAL for authz/API; SCA `NOT_AFFECTED` is MANUAL not PASS.

### Added (cumulative — Phases 1–7)

- **Phase 1 — Core foundation:** 206-control catalog, result policy, assessment lifecycle, SQLite persistence, comparison, Secured badge semantics.
- **Phase 2 — Dynamic (URL):** 40 HTTP/TLS probe plugins, safety/SSRF guards, concurrency limits, optional private-IP policy via env.
- **Phase 3 — Static (repo):** Offline repo assessment (no target code execution); bundled static rules linked to controls.
- **Phase 4 — MCP + parity:** FastMCP stdio server, `security_coach_*` tools wired to shared `AssessmentService`; CLI unchanged at the engine boundary.
- **Phase 5 — Control intelligence:** Per-control coverage, evidence policy, manual workflow enrichment; coverage axes A–I.
- **Phase 6 — Risk intelligence:** `risk-v1` scoring, confidence, correlation/duplicates, attack-path classification (non-exploit), remediation priority; schema v3 tables.
- **Phase 7 — Verification:** `verify` / regression / evidence comparison on top of existing engines; scheduler hooks (callable jobs, **not** a background daemon); schema v4.

### Known honesty boundaries (not “full SAST” / not continuous monitoring)

- **206** catalog controls ≠ **206** fully automated live tests; see `LIMITATIONS.md` and `security-coach coverage`.
- Static repo rules are **pattern/heuristic** checks, not enterprise SAST.
- Phase 7 **verification** is **operator- or MCP-triggered**; it is not 24/7 continuous monitoring.