# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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