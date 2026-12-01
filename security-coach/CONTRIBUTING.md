# Contributing

```bash
cd security-coach
python3.11 -m venv .venv
source .venv/Scripts/activate
pip install -e .
security-coach matrix
```

## Adding a probe

1. `@register` under `src/security_coach/checks/` (imported from `base.all_checks`).
2. Map IDs in `data/check-map.json` **only** when evidence justifies the catalog entry.
3. Add remediation in `data/remediation.json`.
4. Run `security-coach matrix --write COVERAGE.md`.

## Rules

- Shared `runner` for CLI and MCP
- No web dashboard / exploit payloads
- Auth modules: **Blocked** without `--allow-authenticated`
- Prefer fewer honest mappings over inflated coverage
- Do **not** claim 206/206 automated, continuous monitoring, or full SAST in docs or marketing copy
- Releases: follow `docs/release/RELEASE_CHECKLIST.md` — **no CI auto-publish** to PyPI without maintainer sign-off

## Phase 8 smoke (after substantive changes)

```bash
security-coach catalog validate
security-coach doctor
security-coach assess-repo tests/fixtures/static_safe --mode auto --by contrib-smoke
pytest -q   # before release commits; optional for small doc-only PRs
```
