# Security Coach — complete file inventory

Generated: `2026-12-01T06:07:55Z` by `docs/repository/generate_file_inventory.py`.

## Scope

Tree: `security-coach/` (repository root).

Excluded: `.venv`, `__pycache__`, `.pytest_cache`, `dist`, `build`, `*.egg-info`, `var/*.db`, `.git`, `.ruff_cache`.

**252** files indexed · **32** marked **NEW** (promptlib + prompt docs).

## Top-level folder purposes

| Path | Purpose |
|------|---------|
| `src/security_coach/` | Package root: CLI, engines, MCP, storage, prompt library |
| `src/security_coach/promptlib/` | **NEW** — versioned coaching prompt templates (1.0.0) |
| `src/security_coach/mcp/` | FastMCP stdio server (`server.py`) |
| `src/security_coach/dynamic/` | URL assessment runner + probe orchestration |
| `src/security_coach/static/` | Repository static analysis (no code execution) |
| `src/security_coach/services/` | `AssessmentService` shared by CLI and MCP |
| `src/security_coach/storage/` | SQLite persistence + migrations |
| `src/security_coach/verification/` | Phase 7 on-demand verification |
| `src/security_coach/risk/` | Phase 6 risk scoring and prioritization |
| `src/security_coach/data/` | Bundled catalogs and offline advisories |
| `tests/` | Unit tests + fixtures (`fixtures/` for static_safe / vuln repos) |
| `tests/unit/` | pytest modules (includes `test_promptlib.py`) |
| `docs/` | Architecture, security, MCP, release, **prompts**, **repository** inventory |
| `examples/` | Sample MCP client + config templates |
| `.github/workflows/` | CI (ruff, pytest matrix, wheel smoke) |
| `var/` | Local SQLite DB (gitignored), inventory generator script |
| `scripts/` | Maintainer utilities (not prompt library) |

## Entry points

| Entry | Path | Notes |
|-------|------|-------|
| CLI | `src/security_coach/cli.py` | `security-coach` console script |
| MCP | `src/security_coach/mcp/server.py` | `python -m security_coach.mcp.server` · prompts registered here |
| Assessment engine | `src/security_coach/services/assessment.py` | Shared CLI/MCP service |
| Dynamic engine | `src/security_coach/dynamic/` | URL probes |
| Static engine | `src/security_coach/static/` | Repo heuristics |
| Storage / migrations | `src/security_coach/storage/` | SQLite schema v4 |
| Prompt library | `src/security_coach/promptlib/` | `PROMPT_LIBRARY_VERSION` 1.0.0 |
| Tests | `tests/unit/` | `pytest tests/unit -q` |

## Counts by category

| Category | Files |
|----------|------:|
| ci | 1 |
| config | 6 |
| data | 8 |
| docs | 65 |
| other | 1 |
| source | 125 |
| test | 46 |

## File listing

| Path | Size (B) | mtime (UTC) | Category | NEW |
|------|--------:|-------------|----------|:---:|
| `.github/workflows/ci.yml` | 1612 | 2026-12-01T05:44:13Z | ci |  |
| `.gitignore` | 552 | 2026-12-01T05:58:50Z | config |  |
| `CHANGELOG.md` | 5848 | 2026-12-01T05:59:17Z | docs |  |
| `CODE_OF_CONDUCT.md` | 2486 | 2026-12-01T05:33:33Z | docs |  |
| `CONTRIBUTING.md` | 1115 | 2026-12-01T05:35:43Z | docs |  |
| `COVERAGE.md` | 14424 | 2026-11-30T12:10:38Z | docs |  |
| `LICENSE` | 1084 | 2026-11-30T10:45:14Z | docs |  |
| `LIMITATIONS.md` | 2555 | 2026-12-01T05:35:45Z | docs |  |
| `README.md` | 7247 | 2026-12-01T05:58:52Z | docs |  |
| `SECURITY.md` | 1650 | 2026-12-01T05:35:44Z | docs |  |
| `docs/README.md` | 640 | 2026-12-01T05:58:44Z | docs |  |
| `docs/architecture/combined-assessment.md` | 2143 | 2026-12-01T05:11:15Z | docs |  |
| `docs/architecture/control-intelligence.md` | 2813 | 2026-12-01T05:12:28Z | docs |  |
| `docs/architecture/coverage-matrix.md` | 3111 | 2026-12-01T05:12:58Z | docs |  |
| `docs/architecture/coverage-reporting.md` | 2207 | 2026-12-01T05:11:07Z | docs |  |
| `docs/architecture/current-state.md` | 707 | 2026-12-01T05:59:11Z | docs |  |
| `docs/architecture/dynamic-engine.md` | 1606 | 2026-12-01T04:31:46Z | docs |  |
| `docs/architecture/final-architecture.md` | 3038 | 2026-12-01T04:28:07Z | docs |  |
| `docs/architecture/implementation-plan.md` | 310 | 2026-12-01T05:59:32Z | docs |  |
| `docs/architecture/mcp-server.md` | 1231 | 2026-12-01T05:01:43Z | docs |  |
| `docs/architecture/phase1-contracts.md` | 2891 | 2026-12-01T04:25:35Z | docs |  |
| `docs/architecture/risk-intelligence.md` | 5349 | 2026-12-01T05:21:36Z | docs |  |
| `docs/architecture/static-engine.md` | 3143 | 2026-12-01T04:58:19Z | docs |  |
| `docs/architecture/technical-decisions.md` | 1753 | 2026-12-01T04:16:07Z | docs |  |
| `docs/architecture/verification.md` | 1429 | 2026-12-01T05:28:38Z | docs |  |
| `docs/archive/README.md` | 435 | 2026-12-01T05:58:53Z | docs |  |
| `docs/archive/architecture/current-state.md` | 1319 | 2026-12-01T05:59:14Z | docs |  |
| `docs/archive/architecture/implementation-plan.md` | 1665 | 2026-12-01T04:16:11Z | docs |  |
| `docs/archive/phase8/IMPLEMENTATION_REPORT.md` | 4769 | 2026-12-01T05:46:44Z | docs |  |
| `docs/archive/phase8/IMPLEMENTATION_STATUS.md` | 1296 | 2026-12-01T05:59:01Z | docs |  |
| `docs/examples/workflows.md` | 4490 | 2026-12-01T05:35:21Z | docs |  |
| `docs/mcp/client-config.md` | 999 | 2026-12-01T05:01:46Z | docs |  |
| `docs/mcp/prompt-reference.md` | 5235 | 2026-12-01T05:51:56Z | docs | ✓ |
| `docs/mcp/safety.md` | 559 | 2026-12-01T05:01:47Z | docs |  |
| `docs/mcp/tool-reference.md` | 3944 | 2026-12-01T05:28:45Z | docs |  |
| `docs/operations/backup-restore.md` | 3543 | 2026-12-01T05:35:15Z | docs |  |
| `docs/prompts/PROMPT_INVENTORY.md` | 4544 | 2026-12-01T05:59:00Z | docs | ✓ |
| `docs/prompts/PROMPT_LIBRARY.md` | 9563 | 2026-12-01T05:59:01Z | docs | ✓ |
| `docs/release/RELEASE_CHECKLIST.md` | 2584 | 2026-12-01T05:44:13Z | docs |  |
| `docs/release/VERSIONING.md` | 1893 | 2026-12-01T05:35:42Z | docs |  |
| `docs/repository/CLEANUP_AUDIT.md` | 4245 | 2026-12-01T06:02:42Z | docs | ✓ |
| `docs/repository/FINAL_CLEANUP_AUDIT.md` | 5320 | 2026-12-01T06:07:54Z | docs | ✓ |
| `docs/repository/SECURITY_COACH_COMPLETE_FILE_INVENTORY.md` | 22440 | 2026-12-01T06:07:54Z | docs | ✓ |
| `docs/repository/SECURITY_COACH_FOLDER_TREE.txt` | 11435 | 2026-12-01T06:07:54Z | docs | ✓ |
| `docs/repository/generate_complete_tree.py` | 4069 | 2026-12-01T05:58:50Z | docs | ✓ |
| `docs/repository/generate_file_inventory.py` | 7736 | 2026-12-01T05:59:00Z | docs | ✓ |
| `docs/repository/security_coach_file_inventory.json` | 12777 | 2026-12-01T06:07:54Z | docs | ✓ |
| `docs/security/attack-path-analysis.md` | 2194 | 2026-12-01T05:21:43Z | docs |  |
| `docs/security/catalog-integrity.md` | 1320 | 2026-12-01T04:22:40Z | docs |  |
| `docs/security/dependency-analysis.md` | 1670 | 2026-12-01T04:58:53Z | docs |  |
| `docs/security/dependency-audit-phase8.md` | 1493 | 2026-12-01T05:44:07Z | docs |  |
| `docs/security/duplicate-detection.md` | 2092 | 2026-12-01T05:21:43Z | docs |  |
| `docs/security/dynamic-safety.md` | 1365 | 2026-12-01T04:31:50Z | docs |  |
| `docs/security/evidence-policy.md` | 2620 | 2026-12-01T05:11:19Z | docs |  |
| `docs/security/false-positive-policy.md` | 1873 | 2026-12-01T04:59:06Z | docs |  |
| `docs/security/finding-confidence.md` | 2801 | 2026-12-01T05:21:44Z | docs |  |
| `docs/security/finding-correlation.md` | 2729 | 2026-12-01T05:21:43Z | docs |  |
| `docs/security/manual-assessment.md` | 2333 | 2026-12-01T05:11:05Z | docs |  |
| `docs/security/mapping-audit.md` | 2072 | 2026-12-01T04:23:22Z | docs |  |
| `docs/security/probe-reference.md` | 1163 | 2026-12-01T04:31:52Z | docs |  |
| `docs/security/remediation-priority.md` | 1860 | 2026-12-01T05:21:42Z | docs |  |
| `docs/security/risk-scoring.md` | 1843 | 2026-12-01T05:21:39Z | docs |  |
| `docs/security/rule-reference.md` | 3600 | 2026-12-01T04:58:48Z | docs |  |
| `docs/security/secret-handling.md` | 1616 | 2026-12-01T04:58:59Z | docs |  |
| `docs/security/security-audit-phase8.md` | 3834 | 2026-12-01T05:41:05Z | docs |  |
| `docs/security/static-analysis.md` | 2307 | 2026-12-01T04:58:23Z | docs |  |
| `examples/config.example.env` | 980 | 2026-12-01T05:38:06Z | config |  |
| `examples/config.example.json` | 165 | 2026-12-01T05:38:05Z | config |  |
| `examples/mcp-client.example.json` | 252 | 2026-12-01T05:33:40Z | config |  |
| `pyproject.toml` | 1541 | 2026-12-01T05:33:53Z | config |  |
| `src/security_coach/__init__.py` | 106 | 2026-12-01T05:37:55Z | source |  |
| `src/security_coach/attack_paths.py` | 8013 | 2026-12-01T04:18:17Z | source |  |
| `src/security_coach/auth_config.py` | 2835 | 2026-11-30T12:08:01Z | source |  |
| `src/security_coach/backup.py` | 4021 | 2026-12-01T05:37:14Z | source |  |
| `src/security_coach/catalog.py` | 3395 | 2026-11-30T10:46:37Z | source |  |
| `src/security_coach/catalog_matrix.py` | 20109 | 2026-12-01T04:22:11Z | source |  |
| `src/security_coach/catalog_validate.py` | 5442 | 2026-12-01T04:22:01Z | source |  |
| `src/security_coach/checks/__init__.py` | 133 | 2026-11-30T09:24:49Z | source |  |
| `src/security_coach/checks/_meta.py` | 606 | 2026-11-30T09:24:52Z | source |  |
| `src/security_coach/checks/api.py` | 14196 | 2026-12-01T04:19:15Z | source |  |
| `src/security_coach/checks/auth_session.py` | 18480 | 2026-11-30T12:08:49Z | source |  |
| `src/security_coach/checks/authz.py` | 9871 | 2026-11-30T12:08:50Z | source |  |
| `src/security_coach/checks/base.py` | 4204 | 2026-12-01T04:19:06Z | source |  |
| `src/security_coach/checks/cookies.py` | 3047 | 2026-11-30T11:54:18Z | source |  |
| `src/security_coach/checks/eval_policy.py` | 7099 | 2026-11-30T11:53:26Z | source |  |
| `src/security_coach/checks/exposure.py` | 9790 | 2026-11-30T11:54:42Z | source |  |
| `src/security_coach/checks/extra_unauth.py` | 14638 | 2026-11-30T12:05:17Z | source |  |
| `src/security_coach/checks/headers.py` | 10680 | 2026-11-30T11:54:09Z | source |  |
| `src/security_coach/checks/methods.py` | 3327 | 2026-12-01T04:31:09Z | source |  |
| `src/security_coach/checks/recon.py` | 10856 | 2026-11-30T11:55:11Z | source |  |
| `src/security_coach/checks/tls_cert.py` | 4765 | 2026-11-30T11:03:17Z | source |  |
| `src/security_coach/checks/transport.py` | 6261 | 2026-11-30T11:55:02Z | source |  |
| `src/security_coach/cli.py` | 48683 | 2026-12-01T05:40:27Z | source |  |
| `src/security_coach/config.py` | 6612 | 2026-12-01T05:44:09Z | source |  |
| `src/security_coach/core/__init__.py` | 1028 | 2026-12-01T04:27:17Z | source |  |
| `src/security_coach/core/applicability.py` | 7421 | 2026-12-01T05:08:43Z | source |  |
| `src/security_coach/core/comparison.py` | 8072 | 2026-12-01T04:58:08Z | source |  |
| `src/security_coach/core/control_evaluator.py` | 10725 | 2026-12-01T05:08:19Z | source |  |
| `src/security_coach/core/control_intelligence.py` | 14340 | 2026-12-01T05:11:59Z | source |  |
| `src/security_coach/core/engine.py` | 6185 | 2026-12-01T04:27:14Z | source |  |
| `src/security_coach/core/evaluation.py` | 12976 | 2026-12-01T04:25:28Z | source |  |
| `src/security_coach/core/evidence.py` | 5982 | 2026-12-01T04:27:00Z | source |  |
| `src/security_coach/core/findings.py` | 5369 | 2026-12-01T04:26:25Z | source |  |
| `src/security_coach/core/lifecycle.py` | 4875 | 2026-12-01T04:24:38Z | source |  |
| `src/security_coach/coverage.py` | 7425 | 2026-11-30T11:05:58Z | source |  |
| `src/security_coach/data/advisories-offline.json` | 834 | 2026-12-01T04:56:51Z | data |  |
| `src/security_coach/data/check-map.json` | 14876 | 2026-12-01T04:23:20Z | data |  |
| `src/security_coach/data/checklist-70.json` | 8723 | 2026-11-30T09:11:59Z | data |  |
| `src/security_coach/data/control-intelligence.json` | 446864 | 2026-12-01T05:12:03Z | data |  |
| `src/security_coach/data/mapping-audit.json` | 27915 | 2026-12-01T05:08:26Z | data |  |
| `src/security_coach/data/remediation.json` | 38246 | 2026-12-01T04:21:49Z | data |  |
| `src/security_coach/data/stack-adapters.json` | 3667 | 2026-11-30T09:11:59Z | data |  |
| `src/security_coach/data/wstg-136.json` | 13525 | 2026-11-30T09:07:16Z | data |  |
| `src/security_coach/dynamic/__init__.py` | 435 | 2026-12-01T04:30:36Z | source |  |
| `src/security_coach/dynamic/pipeline.py` | 9514 | 2026-12-01T04:32:01Z | source |  |
| `src/security_coach/dynamic/profiles.py` | 2486 | 2026-12-01T04:30:52Z | source |  |
| `src/security_coach/dynamic/registry.py` | 8724 | 2026-12-01T04:31:41Z | source |  |
| `src/security_coach/limits.py` | 2297 | 2026-12-01T04:31:06Z | source |  |
| `src/security_coach/logging_setup.py` | 1162 | 2026-12-01T05:33:19Z | source |  |
| `src/security_coach/manual_submit.py` | 2581 | 2026-12-01T05:19:30Z | source |  |
| `src/security_coach/manual_workflow.py` | 11010 | 2026-12-01T05:08:56Z | source |  |
| `src/security_coach/mcp/__init__.py` | 34 | 2026-11-30T09:28:12Z | source |  |
| `src/security_coach/mcp/contracts.py` | 199 | 2026-12-01T05:00:48Z | source |  |
| `src/security_coach/mcp/server.py` | 32388 | 2026-12-01T05:50:38Z | source |  |
| `src/security_coach/models.py` | 3101 | 2026-11-30T11:01:29Z | source |  |
| `src/security_coach/probes/__init__.py` | 93 | 2026-11-30T09:24:28Z | source |  |
| `src/security_coach/probes/http.py` | 23823 | 2026-12-01T04:19:24Z | source |  |
| `src/security_coach/promptlib/README.md` | 803 | 2026-12-01T05:50:28Z | docs | ✓ |
| `src/security_coach/promptlib/__init__.py` | 1816 | 2026-12-01T05:50:26Z | source | ✓ |
| `src/security_coach/promptlib/assessment_coach.py` | 3037 | 2026-12-01T05:50:02Z | source | ✓ |
| `src/security_coach/promptlib/base.py` | 1961 | 2026-12-01T05:49:42Z | source | ✓ |
| `src/security_coach/promptlib/cli_coach.py` | 1194 | 2026-12-01T05:50:17Z | source | ✓ |
| `src/security_coach/promptlib/cli_commands.py` | 1448 | 2026-12-01T05:49:39Z | source | ✓ |
| `src/security_coach/promptlib/contracts.py` | 1713 | 2026-12-01T05:49:45Z | source | ✓ |
| `src/security_coach/promptlib/coverage_coach.py` | 1353 | 2026-12-01T05:50:08Z | source | ✓ |
| `src/security_coach/promptlib/finding_coach.py` | 2637 | 2026-12-01T05:49:50Z | source | ✓ |
| `src/security_coach/promptlib/mcp_coach.py` | 1086 | 2026-12-01T05:50:15Z | source | ✓ |
| `src/security_coach/promptlib/next_gap_coach.py` | 2530 | 2026-12-01T05:49:55Z | source | ✓ |
| `src/security_coach/promptlib/registry.py` | 2149 | 2026-12-01T05:50:24Z | source | ✓ |
| `src/security_coach/promptlib/remediation_coach.py` | 1839 | 2026-12-01T05:49:58Z | source | ✓ |
| `src/security_coach/promptlib/report_coach.py` | 1648 | 2026-12-01T05:50:10Z | source | ✓ |
| `src/security_coach/promptlib/risk_coach.py` | 1559 | 2026-12-01T05:50:06Z | source | ✓ |
| `src/security_coach/promptlib/secured_journey.py` | 1562 | 2026-12-01T05:50:12Z | source | ✓ |
| `src/security_coach/promptlib/security_principles.py` | 2520 | 2026-12-01T05:49:29Z | source | ✓ |
| `src/security_coach/promptlib/tool_names.py` | 4057 | 2026-12-01T05:49:37Z | source | ✓ |
| `src/security_coach/promptlib/validation.py` | 2034 | 2026-12-01T05:50:20Z | source | ✓ |
| `src/security_coach/promptlib/verification_coach.py` | 1939 | 2026-12-01T05:50:04Z | source | ✓ |
| `src/security_coach/promptlib/version.py` | 144 | 2026-12-01T05:49:25Z | source | ✓ |
| `src/security_coach/prompts.py` | 508 | 2026-12-01T05:50:27Z | source |  |
| `src/security_coach/py.typed` | 0 | 2026-11-30T12:22:00Z | other |  |
| `src/security_coach/remediate.py` | 5642 | 2026-12-01T03:52:33Z | source |  |
| `src/security_coach/result_policy.py` | 4513 | 2026-12-01T05:09:35Z | source |  |
| `src/security_coach/risk/__init__.py` | 265 | 2026-12-01T05:17:56Z | source |  |
| `src/security_coach/risk/attack_path_intel.py` | 5368 | 2026-12-01T05:18:42Z | source |  |
| `src/security_coach/risk/compare.py` | 4337 | 2026-12-01T05:18:54Z | source |  |
| `src/security_coach/risk/confidence.py` | 5248 | 2026-12-01T05:18:13Z | source |  |
| `src/security_coach/risk/correlation.py` | 8668 | 2026-12-01T05:18:24Z | source |  |
| `src/security_coach/risk/duplicates.py` | 7279 | 2026-12-01T05:18:34Z | source |  |
| `src/security_coach/risk/limits.py` | 289 | 2026-12-01T05:17:56Z | source |  |
| `src/security_coach/risk/prioritization.py` | 4094 | 2026-12-01T05:18:48Z | source |  |
| `src/security_coach/risk/scoring.py` | 5554 | 2026-12-01T05:18:05Z | source |  |
| `src/security_coach/risk/service.py` | 8245 | 2026-12-01T05:19:04Z | source |  |
| `src/security_coach/runner.py` | 3282 | 2026-12-01T04:32:02Z | source |  |
| `src/security_coach/scope.py` | 5855 | 2026-12-01T03:59:08Z | source |  |
| `src/security_coach/secured.py` | 10373 | 2026-12-01T04:26:04Z | source |  |
| `src/security_coach/services/__init__.py` | 162 | 2026-12-01T05:00:22Z | source |  |
| `src/security_coach/services/assessment.py` | 26666 | 2026-12-01T05:27:34Z | source |  |
| `src/security_coach/services/coverage_report.py` | 10215 | 2026-12-01T05:08:31Z | source |  |
| `src/security_coach/services/responses.py` | 2135 | 2026-12-01T05:00:48Z | source |  |
| `src/security_coach/stack.py` | 2011 | 2026-11-30T09:24:40Z | source |  |
| `src/security_coach/static/__init__.py` | 249 | 2026-12-01T04:18:14Z | source |  |
| `src/security_coach/static/analyzers/__init__.py` | 750 | 2026-12-01T04:57:15Z | source |  |
| `src/security_coach/static/analyzers/config_hygiene.py` | 8656 | 2026-12-01T04:16:51Z | source |  |
| `src/security_coach/static/analyzers/dataflow.py` | 4166 | 2026-12-01T04:56:41Z | source |  |
| `src/security_coach/static/analyzers/dependency_manifest.py` | 4715 | 2026-12-01T04:17:07Z | source |  |
| `src/security_coach/static/analyzers/dependency_sca.py` | 7770 | 2026-12-01T04:56:50Z | source |  |
| `src/security_coach/static/analyzers/java_security.py` | 3176 | 2026-12-01T04:56:36Z | source |  |
| `src/security_coach/static/analyzers/javascript_security.py` | 3515 | 2026-12-01T04:56:32Z | source |  |
| `src/security_coach/static/analyzers/python_security.py` | 12918 | 2026-12-01T04:57:47Z | source |  |
| `src/security_coach/static/analyzers/secrets.py` | 6011 | 2026-12-01T04:18:03Z | source |  |
| `src/security_coach/static/engine.py` | 3098 | 2026-12-01T04:57:05Z | source |  |
| `src/security_coach/static/fingerprint.py` | 1229 | 2026-12-01T04:56:13Z | source |  |
| `src/security_coach/static/parsers/__init__.py` | 242 | 2026-12-01T04:56:00Z | source |  |
| `src/security_coach/static/parsers/base.py` | 2276 | 2026-12-01T04:56:03Z | source |  |
| `src/security_coach/static/parsers/java_lite.py` | 1260 | 2026-12-01T04:56:10Z | source |  |
| `src/security_coach/static/parsers/javascript.py` | 1821 | 2026-12-01T04:56:08Z | source |  |
| `src/security_coach/static/parsers/python_ast.py` | 2496 | 2026-12-01T04:56:05Z | source |  |
| `src/security_coach/static/profiles.py` | 663 | 2026-12-01T04:56:14Z | source |  |
| `src/security_coach/static/rules.py` | 9912 | 2026-12-01T04:55:58Z | source |  |
| `src/security_coach/static/runner.py` | 16288 | 2026-12-01T05:09:06Z | source |  |
| `src/security_coach/static/walk.py` | 2138 | 2026-12-01T04:16:53Z | source |  |
| `src/security_coach/storage/__init__.py` | 149 | 2026-12-01T04:25:28Z | source |  |
| `src/security_coach/storage/migrations.py` | 14318 | 2026-12-01T05:27:04Z | source |  |
| `src/security_coach/storage/repository.py` | 28227 | 2026-12-01T04:27:01Z | source |  |
| `src/security_coach/store.py` | 4318 | 2026-12-01T05:38:14Z | source |  |
| `src/security_coach/tools_map.py` | 2232 | 2026-11-30T09:28:48Z | source |  |
| `src/security_coach/verification/__init__.py` | 213 | 2026-12-01T05:25:53Z | source |  |
| `src/security_coach/verification/evidence_compare.py` | 6406 | 2026-12-01T05:26:14Z | source |  |
| `src/security_coach/verification/lifecycle.py` | 3896 | 2026-12-01T05:25:57Z | source |  |
| `src/security_coach/verification/limits.py` | 142 | 2026-12-01T05:26:01Z | source |  |
| `src/security_coach/verification/plans.py` | 4001 | 2026-12-01T05:26:06Z | source |  |
| `src/security_coach/verification/regress.py` | 4753 | 2026-12-01T05:26:22Z | source |  |
| `src/security_coach/verification/scheduler.py` | 4051 | 2026-12-01T05:26:28Z | source |  |
| `src/security_coach/verification/service.py` | 25922 | 2026-12-01T05:44:44Z | source |  |
| `src/security_coach/verify.py` | 1232 | 2026-12-01T05:27:02Z | source |  |
| `tests/fixtures/static_safe/Dockerfile` | 105 | 2026-12-01T04:57:27Z | test |  |
| `tests/fixtures/static_safe/command_injection.py` | 87 | 2026-12-01T04:57:24Z | test |  |
| `tests/fixtures/static_safe/requirements.txt` | 30 | 2026-12-01T04:57:26Z | test |  |
| `tests/fixtures/static_safe/secrets_ok.py` | 80 | 2026-12-01T04:57:26Z | test |  |
| `tests/fixtures/static_safe/sql_injection.py` | 99 | 2026-12-01T04:57:24Z | test |  |
| `tests/fixtures/static_safe/xss.js` | 83 | 2026-12-01T04:57:25Z | test |  |
| `tests/fixtures/static_vuln/Dockerfile` | 72 | 2026-12-01T04:57:26Z | test |  |
| `tests/fixtures/static_vuln/command_injection.py` | 164 | 2026-12-01T04:57:24Z | test |  |
| `tests/fixtures/static_vuln/requirements.txt` | 30 | 2026-12-01T04:57:26Z | test |  |
| `tests/fixtures/static_vuln/secrets_bad.py` | 120 | 2026-12-01T04:57:25Z | test |  |
| `tests/fixtures/static_vuln/sql_injection.py` | 142 | 2026-12-01T04:57:44Z | test |  |
| `tests/fixtures/static_vuln/taint_flow.py` | 158 | 2026-12-01T04:57:27Z | test |  |
| `tests/fixtures/static_vuln/xss.js` | 141 | 2026-12-01T04:57:25Z | test |  |
| `tests/fixtures/vuln_repo/.env` | 62 | 2026-12-01T04:17:32Z | test |  |
| `tests/fixtures/vuln_repo/Dockerfile` | 59 | 2026-12-01T04:17:32Z | test |  |
| `tests/fixtures/vuln_repo/app.py` | 117 | 2026-12-01T04:17:32Z | test |  |
| `tests/unit/test_api_gate.py` | 566 | 2026-12-01T04:19:39Z | test |  |
| `tests/unit/test_catalog_phase05.py` | 2788 | 2026-12-01T04:22:24Z | test |  |
| `tests/unit/test_catalog_validate.py` | 307 | 2026-12-01T04:17:33Z | test |  |
| `tests/unit/test_mapping_confidence.py` | 3069 | 2026-12-01T04:23:26Z | test |  |
| `tests/unit/test_phase1_comparison.py` | 2690 | 2026-12-01T04:27:40Z | test |  |
| `tests/unit/test_phase1_engine.py` | 1438 | 2026-12-01T04:27:45Z | test |  |
| `tests/unit/test_phase1_evaluation.py` | 2531 | 2026-12-01T04:27:32Z | test |  |
| `tests/unit/test_phase1_evidence.py` | 1296 | 2026-12-01T04:27:27Z | test |  |
| `tests/unit/test_phase1_lifecycle.py` | 1846 | 2026-12-01T04:27:24Z | test |  |
| `tests/unit/test_phase1_persistence.py` | 4519 | 2026-12-01T05:27:08Z | test |  |
| `tests/unit/test_phase1_secured.py` | 1183 | 2026-12-01T04:27:41Z | test |  |
| `tests/unit/test_phase2_api_gate.py` | 3278 | 2026-12-01T04:32:34Z | test |  |
| `tests/unit/test_phase2_mock_http.py` | 8822 | 2026-12-01T04:32:29Z | test |  |
| `tests/unit/test_phase2_probe_isolation.py` | 2790 | 2026-12-01T04:32:37Z | test |  |
| `tests/unit/test_phase2_probe_registry.py` | 872 | 2026-12-01T04:32:17Z | test |  |
| `tests/unit/test_phase2_profiles.py` | 1163 | 2026-12-01T04:32:19Z | test |  |
| `tests/unit/test_phase2_registry_profiles.py` | 1424 | 2026-12-01T04:31:57Z | test |  |
| `tests/unit/test_phase2_safety.py` | 2925 | 2026-12-01T04:31:53Z | test |  |
| `tests/unit/test_phase3_static_engine.py` | 3630 | 2026-12-01T04:57:34Z | test |  |
| `tests/unit/test_phase4_mcp.py` | 6252 | 2026-12-01T05:10:53Z | test |  |
| `tests/unit/test_phase5_coverage_intelligence.py` | 10004 | 2026-12-01T05:11:15Z | test |  |
| `tests/unit/test_phase5_evaluator_policy.py` | 3202 | 2026-12-01T05:11:51Z | test |  |
| `tests/unit/test_phase6_risk_intelligence.py` | 9261 | 2026-12-01T05:19:58Z | test |  |
| `tests/unit/test_phase7_verification.py` | 8243 | 2026-12-01T05:27:51Z | test |  |
| `tests/unit/test_phase8_migrations.py` | 4800 | 2026-12-01T05:36:34Z | test |  |
| `tests/unit/test_phase8_release.py` | 7006 | 2026-12-01T05:44:03Z | test |  |
| `tests/unit/test_promptlib.py` | 5624 | 2026-12-01T05:50:56Z | test | ✓ |
| `tests/unit/test_scope_safety.py` | 342 | 2026-12-01T04:17:34Z | test |  |
| `tests/unit/test_secured_policy.py` | 812 | 2026-12-01T04:17:35Z | test |  |
| `tests/unit/test_static_repo.py` | 497 | 2026-12-01T04:18:05Z | test |  |
| `uv.lock` | 246481 | 2026-12-01T04:26:16Z | config |  |

## Machine-readable

Full JSON: [`security_coach_file_inventory.json`](./security_coach_file_inventory.json)
