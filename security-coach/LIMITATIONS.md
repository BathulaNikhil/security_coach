# Limitations

Security Coach is a **defensive assessment toolkit**, not a full human penetration-test replacement.

## Automation coverage (honest)

| Layer | Count | Behavior |
|-------|-------|----------|
| Probe plugins | **40** | Live HTTP/TLS (+ gated auth/API) |
| Checklist-70 mapped | **14** | Else Manual/N/A |
| WSTG-136 mapped | **32** | Else Manual/N/A |

`has_automation` means ≥1 probe maps to the ID with justified evidence — **not** a complete WSTG case.

## Auth / session / authz / API modules

- Require `--allow-authenticated` and operator-supplied test identities.
- Without the gate → **Blocked** (never silent Pass).
- Lockout probe needs `--allow-lockout-probe` and is capped at **2** failed logins on the **test** username only.
- Credentials stay in-memory; findings store flags/statuses, not passwords.
- Prefer non-production targets for authz IDOR/vertical checks.

## Not automated in this release

- Default-credential spraying, MFA/SAML/passkey deep tests
- Exploit payloads, injection fuzzing, DoS
- Browser automation (CSRF/DOM XSS deep dives)
- Claiming 206/206 automated

## Interfaces

CLI + Cursor MCP only. No web dashboard.
