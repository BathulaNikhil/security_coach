# Phase 25 — 0.8.1 Beta hardening

## Goals

1. Honest coverage axes (no collapsed %).
2. Workspace isolation claims accurate; strengthen where feasible.
3. Better static SQL detection + profile limitation reporting.
4. Fixtures / FP-FN measurement for new detection behavior.
5. Operator-controlled live-lab harness (gated).
6. Preserve contracts, run gates, update KI register.

## Live validation

**Not run** in Phase 25 without operator-supplied lab authorization. Use:

```bash
set SECURITY_COACH_LAB_AUTHORIZED=1
set SECURITY_COACH_LAB_URL=http://127.0.0.1:PORT/
python scripts/live_lab_harness.py
```

Harness exits `2` when unauthorized.
