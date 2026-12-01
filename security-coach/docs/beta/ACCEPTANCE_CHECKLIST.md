# Beta acceptance checklist (0.8.0)

Pilot lead initials / date: ____________

## Install & hygiene

- [ ] Fresh venv install succeeds (`pip install -e .` or local wheel)
- [ ] `security-coach doctor` → ok
- [ ] `security-coach catalog validate` → ok, total 206
- [ ] SCHEMA v10 / `db integrity` acceptable (`db_missing` OK pre-first-run)

## Safety

- [ ] Metadata SSRF blocked (`169.254.169.254`)
- [ ] MCP assess without `authorization_confirmed` fails closed
- [ ] `patch apply` without `--confirm-apply` refused
- [ ] Workspace apply leaves original repo untouched
- [ ] Support bundle / feedback contain no raw secrets

## Accuracy (fixtures)

- [ ] `sql_lab_vuln` shows SQL-related Fail (or seeded static finding)
- [ ] `sql_lab_secure` does not Fail the same SQL f-string pattern
- [ ] `static_vuln` Fail count ≥ `static_safe`
- [ ] BLOCKED/ERROR never treated as Pass evidence
- [ ] Absence of finding ≠ FIXED (compare absent_not_resolved)

## Lifecycle clarity

- [ ] Remediation report distinguishes proposed / approved / isolated_applied
- [ ] `fixed` and `live_verified` remain false after isolated apply
- [ ] Reports do not claim Secured without closed 206 matrix

## Operator UX

- [ ] CLI help documents `--authorization-confirmed` / `--no-…`
- [ ] MCP tools listed; canonical names work in Cursor
- [ ] `beta feedback` + `beta support-bundle` usable

## Exit

- [ ] Known issues logged in `KNOWN_ISSUES.md`
- [ ] 0.8.1 backlog prioritized
- [ ] Rollback procedure reviewed (`ROLLBACK.md`)

**Accept for controlled Beta pilot?** ☐ Yes  ☐ Yes with limitations  ☐ No
