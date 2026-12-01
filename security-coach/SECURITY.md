# Security Policy

## Responsible use

Security Coach is open source and **defensive**. There is **no host allowlist** (removed per product policy). The product gate remains the **206 checklist** (assess → fix → Secured).

You are responsible for only assessing systems **you own or maintain**. Prefer non-production for authenticated/authz probes.

### Operator attestation (not a host allowlist)

- **CLI:** supply `--by <operator>` (and only target systems you are authorized to test).
- **MCP / AssessmentService:** set `authorization_confirmed=true` for URL assessments. Current tool defaults may accept `true` as the parameter default — agents and operators must still treat attestation as a real policy obligation, not a bypass of SSRF/scope controls.
- Technical SSRF/metadata/scope gates always apply regardless of attestation.

## Safety controls (still enforced)

- http(s) only; credentials-in-URL rejected
- Cloud metadata hosts/IPs always blocked (SSRF)
- DNS/IP pinning; redirect re-scope
- Timeouts, body caps, concurrency gates
- GET/HEAD default; OPTIONS/TRACE/POST only in bounded modules
- Optional: `SECURITY_COACH_DENY_PRIVATE=1` to block loopback/private IPs

## Credentials

- Pass via CLI flags / local JSON / MCP `credentials` object
- Do not commit credential files
- Findings must not retain passwords; session material is in-memory only
- `--allow-lockout-probe` caps failed logins at 2 against the supplied test username

## SQLite assessments database

Default path: `var/assessments.db` (override with `SECURITY_COACH_DB`). Payloads may include evidence snippets even after redaction passes — **protect file permissions** and use `security-coach db backup` before risky experiments. See `docs/operations/backup-restore.md`.

## Reporting issues in Security Coach

Report SSRF bypasses, secret leakage in stored assessments, or backup/restore data-loss bugs **privately** before public disclosure. Use your fork’s security contact or open a private maintainer channel; do not attach production `assessments.db` files to public issues.

Phase 8 defensive review template: `docs/security/security-audit-phase8.md`.
