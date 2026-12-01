# Phase 18 — Limitations

## Verification

- Scenarios are reconstructed from finding evidence, not a separate scenario_runs writer for every probe.
- Authenticated replays without stored credentials are `NOT_COMPARABLE` / blocked — never silent PASS.
- `FIXED` requires FAIL→PASS with the check actually running; 403 / missing route / N/A / blocked browser ≠ fix.
- Fingerprint drift with the same FAIL status is `UNCHANGED`, not `REGRESSED`.

## WebSocket

- Passive/scheme discovery only.
- No handshake origin proof, no subscription auth proof, no message inspection.
- Cleartext `ws://` references may FAIL; presence of `wss://` alone is not “secure”.

## Service Workers

- Registration/scope/Cache API heuristics only.
- Does not unregister workers, clear caches, or read private cached responses.
- Registration alone is never a FAIL.

## WebAssembly

- WSTG-WASM-01 PARTIAL (discovery + metadata peek).
- WASM-02…06 remain MANUAL: no section disassembly, no dynamic instrumentation, no memory corruption testing, no WASI boundary proof.
- Untrusted modules are never instantiated.

## Browser

- Default backend remains HTTP+DOM.
- Playwright optional; Firefox/WebKit not claimed.
- `--allow-browser` still required.
