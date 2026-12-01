# Phase 24 — Real-world Beta validation & acceptance

## Scope executed

Controlled validation of Security Coach **0.8.0** against Phase 23 scenarios S1–S10 using:

- Operator-owned **fixtures** and `examples/demo_apps/`
- Isolated temporary DB / workspaces
- **No** publish, deploy, commit, or unauthorized target testing

## How to re-run

```bash
python scripts/phase24_validation_run.py
# writes docs/beta/evidence/phase24_latest.json
pytest tests/unit/test_phase23_beta_pilot.py tests/unit/test_phase22_e2e_integration.py -q
```

## Acceptance posture

See `ACCEPTANCE_EVIDENCE.md`. Machine gates: **0 FAIL**. Live URL / auth / browser remain **PARTIAL/SKIP** until an authorized lab is provided by the pilot operator. **Human pilot-lead sign-off is mandatory** before claiming BETA_ACCEPTED.
