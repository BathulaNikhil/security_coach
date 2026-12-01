# Known issues register — Beta 0.8.1

| ID | Severity | Area | Summary | Workaround | Status |
|----|----------|------|---------|------------|--------|
| KI-01 | Med | Coverage | Only ~25/206 controls AUTOMATED (catalog honesty) | Expect MANUAL/PARTIAL; use multi-axis coverage report — do not conflate feasibility / probes / classification / validated | Mitigated (0.8.1 axes) |
| KI-02 | Med | Isolation | Workspace is directory copy + UUID jail, not OS sandbox | Do not treat as hard isolation; read `isolation_claims` / limitation string | Mitigated (0.8.1 honesty + integrity check) |
| KI-03 | Med | Claims | Isolated apply ≠ FIXED/live verified | Read remediation `distinctions` / legend | Open |
| KI-04 | Low | Types | mypy not in CI | Rely on pytest + ruff syntax | Open |
| KI-05 | Low | UX | CLI/MCP attestation omit semantics differ | Always pass explicit authorization in automation | Open |
| KI-06 | Low | Scale | Monolithic `cli.py` / `mcp/server.py` | Incremental extract (Phase 21+) | Open |
| KI-07 | Low | Docs | Live URL scenarios need operator lab | Use fixtures first; `scripts/live_lab_harness.py` when authorized | Mitigated (harness gated) |
| KI-08 | Info | Soft-404 / SPA | Evidence quality heuristics may FP/FN | Review evidence; submit MANUAL | Open |
| KI-09 | Med | Static | `profile=quick` omits Python/JS/Java injection rules | Use `--profile standard`; see `profile_limitations` meta | Mitigated (0.8.1 meta + CLI help) |
| KI-10 | Med | Static | SQL assignment-only previously missed | Assignment-only now LOW confidence; sinks HIGH; safe bound params skipped | Mitigated (0.8.1) |
| KI-11 | Info | Pilot | Live URL / auth / browser scenarios not run without operator lab | Provide authorized lab before claiming S3/S4/S6 PASS | Open (harness ready; no unauthorized run) |

Update this table during the pilot; link feedback IDs from `beta feedback` files.

## Phase 24 run notes

- Validation runner: `scripts/phase24_validation_run.py`
- Evidence: `docs/beta/evidence/phase24_latest.json`
- Demo apps corrected to use `cursor.execute` + f-string (vuln) vs bound params (secure) so standard profile detects SQL.

## Phase 25 notes

- Coverage report exposes `metric_axes` (theoretical_feasibility / implemented_probes / automation_classification / validated_assessment_coverage).
- Live lab: `scripts/live_lab_harness.py` — refuses unless `SECURITY_COACH_LAB_AUTHORIZED=1` and `SECURITY_COACH_LAB_URL` set.
- Version bumped to **0.8.1**; no PyPI publish/tag in this phase.
