# Business-logic testing (Phase 16)

All scenarios require an explicit `business_logic` (or `busl_policy`) object in auth config.

## Gates

1. `--allow-api-probes` / `--api-base`
2. `--allow-api-write-tests`
3. `test_environment` / `isolated_test_environment`
4. `business_logic.allow_writes`
5. Phase 14 authorized test accounts for authenticated steps

## Engines

See `WORKFLOW_STATE_TRANSITIONS.md`, `TRANSACTION_INTEGRITY.md`, and probe docs in `PHASE16_ADVANCED_APPLICATION_SECURITY.md`.

Validate policy offline: `security-coach busl policy policy.json`.
