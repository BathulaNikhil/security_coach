# Dependency audit — Phase 8

**Date:** 2026-12-01 · **Package:** security-coach 0.8.0  
**Method:** `pip-audit` against a clean wheel install + review of `pyproject.toml` / `uv.lock`.

## Runtime dependencies

| Package | Constraint | Notes |
|---------|------------|-------|
| `mcp[cli]` | `>=1.6.0,<2` | Sole declared runtime dependency |

Dev optional: `pytest>=8`, `ruff>=0.6`. Build: `setuptools>=68`, `wheel`.

## pip-audit results (clean venv + wheel)

- Auditing `security-coach` itself is skipped (not on PyPI yet) — expected.
- Hits observed in the smoke venv were **`pip` 24.0** and **`setuptools` 65.5.0** (tooling shipped with the venv), not application runtime code.
- **Action:** CI/operators should use current `pip`/`setuptools` when building; no blind mass upgrade of `mcp` in Phase 8 without regression tests.
- Re-run before PyPI publish: `python -m pip install -U pip setuptools && pip install . && pip-audit`.

## License

- Project: MIT (`LICENSE`).
- Runtime dep `mcp` is open-source (verify SPDX on publish day). No known copyleft conflict for MIT distribution of Security Coach itself.

## Lockfile

- `uv.lock` present for reproducible resolution when using `uv`.
- setuptools/`pip install .` still resolves within the declared ranges.

## Conclusion

No confirmed **runtime** CVE requiring a dependency pin change for 0.8.0-rc based on this audit pass. Toolchain (`pip`/`setuptools`) vulnerabilities in ephemeral venvs are operator hygiene, documented above.
