# Versioning policy

## Package (source of truth for pip)

- **Field:** `version` in `pyproject.toml` (`[project]`).
- **Scheme:** [Semantic Versioning 2.0.0](https://semver.org/):
  - **MAJOR** — breaking CLI/MCP contracts, incompatible DB migrations without upgrade path, removed tools.
  - **MINOR** — new tools/commands, schema migrations with upgrade, new probes or static rules (behavior additions).
  - **PATCH** — bug fixes, docs, performance; no breaking contract changes.

**Current line:** `0.8.1` Beta in `pyproject.toml`. First PyPI publish remains a **manual** orchestrator action — see `RELEASE_CHECKLIST.md`.

**Release candidate (Phase 26):** keep package version **`0.8.1`** (Beta classifier). Proposed git tag on approval only: **`v0.8.1-rc1`**. Do **not** apply PEP 440 `0.8.1rc1` unless explicitly approved for TestPyPI.

Consumers should pin `security-coach==<version>` in automation; do not assume `main` is stable.

## MCP server `VERSION` string

- **Field:** `VERSION` in `src/security_coach/mcp/server.py` (exposed in MCP `initialize` / tool metadata).
- **Policy:** Track the **major product line** (Phase milestones have used `0.4.x` … `0.7.x`). On release, align **major.minor** with the published package **major.minor** so agents and humans see a consistent product generation.
- **Patch** drift between MCP `VERSION` and `pyproject` patch is acceptable only during development; **release commits must reconcile** both.

## Other version labels (not PyPI)

| Label | Location | Meaning |
|-------|----------|---------|
| `ENGINE_VERSION` | `core/lifecycle.py` | Assessment engine generation |
| `CATALOG_VERSION` | `core/lifecycle.py` | Bundled 206 catalog bundle id |
| `SCHEMA_VERSION` | `storage/migrations.py` | SQLite schema (currently **10**) |
| `SCORING_MODEL_VERSION` | `risk/scoring.py` | Risk model id (`risk-v1`) |

Bump these only when behavior or storage changes; document in `CHANGELOG.md`.

## Changelog

Follow `CHANGELOG.md` ([Keep a Changelog](https://keepachangelog.com/)). User-facing changes belong under `[Unreleased]` until tag day.