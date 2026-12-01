# Technical decisions

## TD-001 — Evolve in place (no big-bang rewrite)

**Decision:** Keep `src/security_coach` package layout; add `static/`, validators, CLI aliases. Defer full `core/` / `dynamic/` directory rename until tests protect behavior.

**Why:** Existing 40 probes + MCP + Secured badge work. Forced restructure risks regressions.

## TD-002 — No host allowlist

**Decision:** Product gate is the 206 checklist, not authorize/allowlist. Keep cloud-metadata SSRF blocks and optional `SECURITY_COACH_DENY_PRIVATE=1`.

**Why:** Explicit maintainer/OSS requirement. Master prompt’s “authorization confirmation” is satisfied by operator running the tool on targets they maintain; we do not restore allowlist.json.

## TD-003 — Shared Assessment model for URL and repo

**Decision:** Reuse `Assessment` / `Finding`. Repo assessments use `target_url="repo://…"` and `meta.kind` ∈ {`url`,`repo`,`project`}.

**Why:** One store, one Secured badge, one report path.

## TD-004 — Honest automation

**Decision:** Mapped probe ≠ control fully tested. Coverage reports distinguish `has_automation` from Pass evidence.

## TD-005 — Static analysis without executing repo code

**Decision:** Read-only walk; skip VCS/deps dirs; no `pip install` / `npm install` of target; no CVE invention — dependency analyzer emits Manual/guidance when manifests exist.

## TD-006 — Combined assessment

**Decision:** `assess-project` runs URL + repo engines, merges findings with `meta.source` ∈ {`dynamic`,`static`}, then single `refresh_assessment_meta`.

## TD-007 — Tests restored for production quality

**Decision:** Reintroduce `tests/` and CI despite earlier “remove tests” cleanup — master acceptance requires verification.
