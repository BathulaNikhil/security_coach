# Phase 9.1 — Final cleanup audit

**Date:** 2026-12-01  
**Package:** `0.8.0` Beta · Prompt Library `1.0.0`  
**Pytest collected before cleanup:** **189** tests (30 modules)

## Decision summary

| Category | Action |
|----------|--------|
| Test modules | **0 deleted** — all ACTIVE or intentional thin/fast layers over phase suites |
| Project Markdown | **0 deleted** — living docs kept; historical already under `docs/archive/` |
| Root files | **No moves required** — essential OSS files already at root |
| Temporary artifacts | **Removed** — caches, `dist/`, temp smoke venvs, scratch scripts |

Clarity over lowest file count. Security regression tests preserved.

---

## 1. Test audit (30 modules / 189 tests)

All under `tests/` · `testpaths = ["tests"]` · collected by CI `pytest -q`.

| File | Classification | Why retained |
|------|----------------|--------------|
| `test_phase1_*.py` (7) | ACTIVE | Lifecycle, evidence, evaluation, persistence, secured, engine, comparison |
| `test_phase2_*.py` (7) | ACTIVE | Dynamic probes, safety/SSRF, profiles, registry, API gate, mock HTTP |
| `test_phase3_static_engine.py` | ACTIVE | Static engine + fixtures |
| `test_phase4_mcp.py` | ACTIVE | MCP tools / auth / redaction |
| `test_phase5_*.py` (2) | ACTIVE | Coverage intelligence + evaluator policy |
| `test_phase6_risk_intelligence.py` | ACTIVE | risk-v1 |
| `test_phase7_verification.py` | ACTIVE | Verification lifecycle |
| `test_phase8_*.py` (2) | ACTIVE | Migrations + release/config/backup |
| `test_promptlib.py` | ACTIVE | Prompt library 1.0.0 |
| `test_catalog_phase05.py` | ACTIVE | Catalog 206 + remediations |
| `test_mapping_confidence.py` | ACTIVE | Mapping confidence rules |
| `test_catalog_validate.py` | DUPLICATE (partial) | Thin `validate_catalogs` — **kept** (fast CI smoke sibling) |
| `test_api_gate.py` | DUPLICATE (partial) | Check-layer API HTTPS gate — **kept** |
| `test_scope_safety.py` | DUPLICATE (partial) | Metadata/localhost scope — **kept** (security guarantee) |
| `test_secured_policy.py` | ACTIVE | result_policy Pass/Blocked rules |
| `test_static_repo.py` | ACTIVE | `vuln_repo` e2e static assessment |

**Removed tests:** none.  
**Coverage impact:** none.

---

## 2. Markdown audit

### Project Markdown reviewed (excl. `.venv` / caches)

Root: README, CHANGELOG, LIMITATIONS, SECURITY, CONTRIBUTING, CODE_OF_CONDUCT, COVERAGE, LICENSE (not md).  
`docs/**` architecture, security, mcp, prompts, release, operations, examples, repository, archive.  
`src/security_coach/promptlib/README.md`.

### Retained (CURRENT)

All living docs under `docs/architecture/`, `docs/security/`, `docs/mcp/`, `docs/prompts/`, `docs/release/`, `docs/operations/`, `docs/examples/`, `docs/README.md`, root OSS docs, `LIMITATIONS.md`, generated `COVERAGE.md` (regen via CLI), inventory docs.

### Retained (HISTORICAL)

`docs/archive/**` — Phase 8 reports + superseded architecture snapshots. Genuine history; not deleted.

### Removed Markdown

| Path | Type | Reason | Evidence | Replacement |
|------|------|--------|----------|-------------|
| *(none)* | — | No obsolete/unrelated project `.md` without operational or historical value | Full tree review | — |

### Consolidated / archived this pass

None beyond Phase 9 archive already in place. Living `current-state.md` / `implementation-plan.md` remain **pointers** (not duplicates of archive bodies).

### Not deleted (MANUAL REVIEW)

| Path | Note |
|------|------|
| `docs/prompts/PROMPT_INVENTORY.md` | Overlaps LIBRARY slightly; keep as discovery record |
| `COVERAGE.md` | Generated snapshot; keep tracked for contributor convenience |
| `docs/repository/CLEANUP_AUDIT.md` | Phase 9 record; keep next to inventories |

---

## 3. Root directory

**Kept:** README, LICENSE, pyproject.toml, uv.lock, .gitignore, SECURITY, CONTRIBUTING, CODE_OF_CONDUCT, CHANGELOG, LIMITATIONS, COVERAGE.md, `.github/`, `docs/`, `examples/`, `src/`, `tests/`, `var/` (gitignored runtime).

**No root Markdown moved** — already correctly placed.

---

## 4. Temporary artifacts removed

| Path | Reason |
|------|--------|
| `dist/` | Rebuildable; not source |
| `.pytest_cache/` | Disposable |
| `.ruff_cache/` | Disposable |
| `**/__pycache__/` | Disposable |
| `src/security_coach.egg-info/` (if present) | Disposable |
| `%TEMP%/security-coach-phase9-venv` | Phase 9 smoke venv |
| `%TEMP%/sc-smoke-venv` | Install smoke venv |
| `var/_p91_audit.sh` | Scratch |

**Not removed:** `.venv/` (dev environment), `var/assessments.db` (local user data), inventory generators under `docs/repository/`.

`.gitignore` already covers these disposable paths.

---

## 5. Validation (executed 2026-12-01)

| Check | Result |
|-------|--------|
| pytest | **189 passed** (1 cache-path warning on Windows; non-fatal) |
| pytest --collect-only | **189 tests collected** |
| ruff | All checks passed |
| catalog validate | ok (206) |
| prompt registry | 13 prompts · version 0.8.0 |
| doctor / CLI --help | ok |
| wheel + sdist build | ok |
| fresh venv install + import | wheel_smoke_ok |
| MCP `main` importable | ok |
| inventory regen | **252** files / **38** dirs (final) |

Temporary `dist/` and smoke venv removed again after successful validation.
