# Security audit — Phase 8 (defensive self-review)

**Scope:** Security Coach itself (CLI/MCP/engines/persistence), not customer targets.  
**Date:** 2026-12-01 · **Package:** 0.8.0 (Beta)  
**Method:** Code review + existing unit tests + packaging smoke. Not a paid pentest.

## Summary

| Severity | Count | Status |
|----------|------:|--------|
| Critical | 0 | — |
| High | 1 | Mitigated / documented |
| Medium | 4 | Mitigated or accepted with docs |
| Low | 3 | Accepted / tracked |

## Findings

### H1 — Private/loopback scanning allowed by default
- **Evidence:** `scope.py` allows private IPs unless `SECURITY_COACH_DENY_PRIVATE=1` or `ALLOW_PRIVATE=0`.
- **Risk:** Accidental scan of internal hosts if misused.
- **Remediation:** Documented; `doctor`/`config` surface deny_private; CI examples use localhost fixtures intentionally.
- **Verify:** `SECURITY_COACH_DENY_PRIVATE=1 security-coach doctor`
- **Status:** Accepted for local-lab OSS default; operators must tighten for shared hosts.

### M1 — MCP authorization is caller-attested
- **Evidence:** `authorization_confirmed` is a boolean tool argument.
- **Risk:** A compromised MCP client can assert authorization.
- **Remediation:** Documented in MCP safety docs; cannot fully solve in-process.
- **Status:** Accepted with documentation (trust the MCP host).

### M2 — Assessment payloads store evidence JSON in SQLite
- **Evidence:** `store.save_assessment` writes full `payload` blob.
- **Risk:** Sensitive snippets if redaction missed before persist.
- **Remediation:** `redact_secrets` on evidence paths; doctor/backup docs warn to protect DB files.
- **Status:** Partially mitigated; DB file permissions are operator responsibility.

### M3 — Version drift historically (package vs MCP VERSION)
- **Evidence:** Prior package `0.1.0` vs MCP `0.7.0`.
- **Remediation:** Synced to **0.8.0** in Phase 8; `config.package_version` from importlib metadata; `__init__.__version__` aligned.
- **Status:** Fixed.

### M4 — Default DB path unsafe for installed wheels (historical)
- **Evidence:** Older defaults used checkout `var/` or CWD; risk of writing under unexpected cwd.
- **Remediation:** Installed default is `~/.security-coach/assessments.db`; checkout keeps `<repo>/var/`; `SECURITY_COACH_DB` overrides.
- **Verify:** Clean venv `pip install dist/*.whl` then `config --json` shows home path, not site-packages.
- **Status:** Fixed in Phase 8.

### L1 — In-package `.github/workflows/ci.yml` assumes standalone root
- **Evidence:** Monorepo needs parent workflow `working-directory: security-coach`.
- **Remediation:** Both workflows updated; documented in RELEASE_CHECKLIST.
- **Status:** Mitigated.

### L2 — Logging historically incomplete for CLI
- **Evidence:** CLI used print-to-stderr; engines may log without handlers.
- **Remediation:** `logging_setup.configure_logging` + MCP uses it; CLI doctor/config added.
- **Status:** Mitigated for MCP; CLI structured logging remains optional.

### L3 — Dependency surface is small but mcp pulls transitive tree
- **Evidence:** Runtime dep `mcp[cli]>=1.6.0,<2` + `uv.lock`.
- **Remediation:** Lockfile present; CI install from wheel; no blind mass upgrades in Phase 8.
- **Status:** Accepted; re-audit on release.

## Controls verified present

- URL: scheme allowlist, no userinfo, metadata host/IP block, DNS pinning hooks, timeouts/body caps in registry, concurrency gates.
- Repo: bounded walk, skip vendor dirs, no code execution / no pip install in static runner.
- MCP: stderr logging, auth gates on URL verify/assess, tool thin wrappers.
- Persistence: foreign_keys pragma, versioned migrations, backup/restore + integrity_check helpers.

## Explicit non-claims

- Not a formal certification audit.
- Not continuous monitoring.
- Not full commercial SAST coverage of 206 controls.
