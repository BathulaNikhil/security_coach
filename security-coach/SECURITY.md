# Security Policy

## Responsible use

Assess only systems you own or are explicitly authorized to test. Prefer non-production for authenticated/authz probes.

## Scope controls

- Host allowlist (`authorize`)
- `--allow-private` for loopback/private IPs
- Metadata endpoints always blocked
- DNS/IP pinning; redirect re-scope
- Timeouts, body caps, concurrency gates
- GET/HEAD default; OPTIONS/TRACE/POST only in bounded modules

## Credentials

- Pass via CLI flags / local JSON / MCP `credentials` object
- Do not commit credential files
- Findings must not retain passwords; session material is in-memory only
- `--allow-lockout-probe` caps failed logins at 2 against the supplied test username

## Reporting issues in Security Coach

Report scope bypasses or secret leakage privately before public disclosure.
