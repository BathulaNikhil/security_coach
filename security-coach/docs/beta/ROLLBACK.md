# Rollback procedure — Beta 0.8.0

## When to roll back

- Data corruption / failed integrity check after upgrade
- Critical safety regression (SSRF bypass, secret leakage in exports)
- Blocking install failure for the pilot cohort

## Steps (local / controlled)

1. **Stop** new assessments; keep feedback/support files for triage.
2. **Backup** current DB: `security-coach db backup --dest ./assessments-pre-rollback.db`
3. **Restore** last known-good backup:  
   `security-coach db restore <good-backup.db> --force`  
   (creates `.pre-restore-*` safety copy automatically)
4. **Reinstall** previous package version or checkout:  
   `pip install --force-reinstall <previous-wheel-or-tag>`
5. **Verify**: `security-coach doctor` && `security-coach catalog validate` && `security-coach db integrity`
6. **Record** incident in `KNOWN_ISSUES.md` and a `beta feedback --class crash|security_concern`

## Notes

- Workspaces under `SECURITY_COACH_WORKSPACES` can be deleted after cleanup; originals should already be untouched.
- Do **not** force-push or republish from this procedure — human release owner decides.
