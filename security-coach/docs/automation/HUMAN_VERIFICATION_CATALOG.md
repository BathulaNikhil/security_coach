# Human Verification Catalog — Phase 12.2

Controls that remain dependent on human judgment or are unsupported for automation.

HUMAN_JUDGMENT_REQUIRED: **7**
UNSUPPORTED feasibility: **2**

| Control ID | Title | Current | Domain | Why human / unsupported |
|------------|-------|---------|--------|-------------------------|
| `wstg.WSTG-ATHN-06` | Weak auth methods | UNSUPPORTED | unsupported | wstg.WSTG-ATHN-06: catalog UNSUPPORTED — no safe meaningful automation path in current architecture. |
| `wstg.WSTG-ATHN-13` | OIDC RP | UNSUPPORTED | unsupported | wstg.WSTG-ATHN-13: catalog UNSUPPORTED — no safe meaningful automation path in current architecture. |
| `wstg.WSTG-CLNT-16` | Cross-site leaks | PARTIAL | transport | Only presence-style COOP/CORP probes exist (INDIRECT). Header presence must not Pass XS-Leak; real CLNT-16 needs human/browser oracle tests. |
| `wstg.WSTG-WASM-01` | WebAssembly 1 | MANUAL | wasm | wstg.WSTG-WASM-01: WebAssembly 'WebAssembly 1' lacks a safe mature engine in-product; keep human-led review. |
| `wstg.WSTG-WASM-02` | WebAssembly 2 | MANUAL | wasm | wstg.WSTG-WASM-02: WebAssembly 'WebAssembly 2' lacks a safe mature engine in-product; keep human-led review. |
| `wstg.WSTG-WASM-03` | WebAssembly 3 | MANUAL | wasm | wstg.WSTG-WASM-03: WebAssembly 'WebAssembly 3' lacks a safe mature engine in-product; keep human-led review. |
| `wstg.WSTG-WASM-04` | WebAssembly 4 | MANUAL | wasm | wstg.WSTG-WASM-04: WebAssembly 'WebAssembly 4' lacks a safe mature engine in-product; keep human-led review. |
| `wstg.WSTG-WASM-05` | WebAssembly 5 | MANUAL | wasm | wstg.WSTG-WASM-05: WebAssembly 'WebAssembly 5' lacks a safe mature engine in-product; keep human-led review. |
| `wstg.WSTG-WASM-06` | WebAssembly 6 | MANUAL | wasm | wstg.WSTG-WASM-06: WebAssembly 'WebAssembly 6' lacks a safe mature engine in-product; keep human-led review. |

## Residual human confirmation

Even FULLY/PARTIAL/credential/config feasible controls may remain MANUAL in honesty until evidence is implemented. PARTIALLY_AUTOMATABLE and prerequisite-dependent rows always retain Manual/Blocked paths when evidence is incomplete.
