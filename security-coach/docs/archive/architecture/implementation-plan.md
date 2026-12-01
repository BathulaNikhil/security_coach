# Implementation plan

## Phase 0 — Audit ✅ (this doc set)

Deliverables: `current-state.md`, `implementation-plan.md`, `coverage-matrix.md`, `technical-decisions.md`.

## Phase 1 — Core foundation

- [ ] Catalog validator (`catalog validate` / MCP)
- [ ] Result policy helpers (PASS needs evidence; N/A needs justification)
- [ ] Assessment `meta.kind` + engine version
- [ ] Soft schema version on SQLite

## Phase 2 — Dynamic (URL)

- [ ] CLI/MCP `assess-url` → existing `run_assessment`
- [ ] Keep 40 probes; document safety matrix
- [ ] Local vs remote private IP policy (env DENY_PRIVATE)

## Phase 3 — Static (repo)

- [ ] `static/runner.py` + secrets/config/dependency analyzers
- [ ] `assess-repo` CLI/MCP
- [ ] Fixtures: secure + vuln sample trees

## Phase 4 — Intelligence

- [ ] `attack_paths.explain_finding`
- [ ] Wire explain into report / MCP `get_attack_path`

## Phase 5–6 — CLI + MCP parity

- [ ] Commands: assess-url, assess-repo, assess-project, status, fix-queue, explain, coverage, catalog validate, export
- [ ] MCP tools matching master list (aliases to existing where possible)

## Phase 7 — Combined

- [ ] `assess-project --repo --url`

## Phase 8 — Verify / report

- [ ] Existing verify + compare + Secured; markdown/JSON export

## Phase 9 — Hardening

- [ ] pytest suite, GitHub Actions, IMPLEMENTATION_STATUS.md honesty

## Parallel ownership

| Owner | Paths |
|-------|--------|
| Catalog | `data/*`, `catalog*.py`, validator |
| Dynamic | `checks/`, `probes/`, `runner.py` |
| Static | `static/` |
| CLI/MCP | `cli.py`, `mcp/server.py` |
| Persist | `store.py` |
| QA | `tests/`, `.github/workflows/` |
