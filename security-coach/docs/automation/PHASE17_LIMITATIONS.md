# Phase 17 limitations

- Default engine is HTTP+DOM, not full Chromium coverage.
- Firefox/WebKit not implemented.
- True client-only DOM XSS (hash-only) needs Playwright JS execution (not default).
- Stored XSS write path not automated (requires Phase 15/16 write gates + fixtures).
- Many CLNT controls remain MANUAL (WebSockets, service workers, CSS injection, etc.).
