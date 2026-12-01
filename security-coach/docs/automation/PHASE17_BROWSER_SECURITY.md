# Phase 17 — Browser & Client-Side Security

**Status:** COMPLETE_WITH_LIMITATIONS  
**Package:** 0.8.0

## Honesty (measured)

| Level | Count |
|---|---:|
| AUTOMATED | 25 |
| PARTIAL | **42** |
| MANUAL | **137** |
| UNSUPPORTED | 2 |

Probes: **68**.

## Architecture

Default backend: **HTTP+DOM** (stdlib HTML parser + scoped transport).  
Optional: `pip install security-coach[browser]` (Playwright Chromium) for live storage *key* listing.

Gate: `--allow-browser`. No form submits, purchases, or administrative clicks.

## Probes

| Probe | Focus |
|---|---|
| `browser.discovery` | Links/forms/scripts/iframes |
| `browser.dom_xss_marker` | Inert marker HTML context |
| `browser.html_injection` | Angle-bracket reflection |
| `browser.storage_keys` | Key names only |
| `browser.postmessage` | Listener + origin heuristics |
| `browser.csp_effective` | Header/meta CSP correlation |
| `browser.sourcemap_exposure` | sourceMappingURL |
| `browser.open_redirect` | location.* / redirect param |

## Control mapping (PARTIAL)

- `WSTG-CLNT-01` (deepened), `CLNT-03`, `CLNT-04`, `CLNT-10`, `CLNT-11`
- Frozen transport: CLNT-07 / 08 / 16 unchanged

## CLI / MCP

- `security-coach browser discover|inspect <url>`
- `security-coach assess ... --allow-browser`
- MCP: `security_coach_browser_inspect`
