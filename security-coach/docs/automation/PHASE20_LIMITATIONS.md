# Phase 20 — Limitations

- Isolation is a **directory copy**, not an OS sandbox, container, or network jail.
- Untrusted repository scripts/tests/builds are **not executed** (recorded as NOT_RUN/BLOCKED).
- Isolated apply never updates the original worktree or claims live/production repair.
- `FIXED` still requires evidence-based Phase 18 verification against an authorized target after real deployment/promotion.
- Deterministic SQL/cookie/header rewrites cover only narrow, unambiguous patterns.
- External LLM remains disconnected; local template provider unchanged.
- Meta history remains primary; SQLite v10 tables provide audit schema without removing meta.
