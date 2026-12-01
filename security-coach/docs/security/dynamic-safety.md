# Dynamic assessment safety

Security Coach Mode A is a **defensive observation** engine.

## Always enforced

- http/https only; credentials-in-URL rejected
- Cloud metadata hosts/IPs blocked (`169.254.169.254`, `metadata.google.internal`, …)
- DNS resolve → allow only validated IPs → **IP pin** on connect (TOCTOU-safe)
- Redirects: no auto-follow; each hop re-scoped and re-pinned (`scope_redirect_denied`)
- Body cap (`MAX_BODY_BYTES`), timeouts, redirect cap (`MAX_REDIRECTS`)
- Probe concurrency gate + per-assessment request budget
- Safe methods by default (`GET`/`HEAD` via `probe_url`)
- `scoped_request` may allow `OPTIONS`/`TRACE`/`POST` only when caller opts in (API/auth modules)
- No brute force, no DoS, no destructive methods (`DELETE`/`PUT` not used)
- No unrestricted crawling — recon uses a fixed path list

## API gate

`api.*` probes stay **BLOCKED** unless:

```bash
--allow-api-probes
# or
--api-base https://api.example.com
```

A safety block is always `BLOCKED` (never `Pass`).

## Local / private targets

Private/loopback is allowed by default for local labs. Tighten with:

```bash
SECURITY_COACH_DENY_PRIVATE=1
# or CLI
--no-allow-private
```

## Evidence hygiene

Findings must not store Authorization headers, session tokens, passwords, or raw credential material. Redaction is applied through the Phase 1 evidence engine.
