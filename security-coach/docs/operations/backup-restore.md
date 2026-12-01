# SQLite backup and restore (Phase 8)

Assessment history, evidence blobs, verification state, and risk snapshots live in a single SQLite file (default: `var/assessments.db`). Treat that file like **sensitive operational data** — it can contain URL snippets, headers, and redacted evidence from assessments you own.

**Not a substitute for:** encrypted off-site backups, key management, or DB-file permissions on shared hosts. Security Coach does **not** run continuous backup daemons.

## Defaults and configuration

| Setting | Source |
|---------|--------|
| Database path | `SECURITY_COACH_DB` or `var/assessments.db` under the package tree |
| Resolved values (no secrets) | `security-coach config` |
| Health before backup | `security-coach doctor` (catalog + config + DB integrity summary) |

See `examples/config.example.env` for optional `SECURITY_COACH_*` variables.

## Backup (CLI)

Uses the SQLite online backup API (`sqlite3.Connection.backup`) so readers can stay open, then runs `PRAGMA integrity_check` on the copy.

```bash
cd security-coach
source .venv/Scripts/activate   # Git Bash on Windows

# Default: timestamped file next to the source DB
security-coach db backup

# Explicit destination
security-coach db backup --dest ./var/assessments-backup-manual.db
```

Success JSON includes `"ok": true`, `"source"`, `"backup"`, and `"integrity_check": "ok"`.

**Smoke-verified (2026-12-01):** `db backup --dest var/test-backup-smoke.db` on schema **v4** DB.

## Integrity check

```bash
security-coach db integrity
```

Reports `PRAGMA integrity_check`, path, and table list (including Phase 7 verification and risk tables).

`security-coach doctor` embeds the same integrity result under `"database"` without printing secrets.

## Restore

Restore **overwrites** the live database path unless you point `SECURITY_COACH_DB` elsewhere first.

```bash
# Fails if destination exists (safety)
security-coach db restore ./var/assessments-backup-manual.db

# Overwrite after review — creates a .pre-restore-<timestamp> safety copy of the current file
security-coach db restore ./var/assessments-backup-manual.db --force
```

Behavior (`security_coach.backup.restore_database`):

1. Refuses missing or corrupt backup files (`integrity_check` on backup first).
2. If target exists: requires `force`; copies current DB to `*.pre-restore-*` before replace.
3. Returns `schema_version` from `schema_migrations` after open.

**Lab restore drill (non-production):**

```bash
security-coach db backup --dest ./var/drill-backup.db
# ... optional: run a throwaway assessment ...
security-coach db restore ./var/drill-backup.db --force
security-coach catalog validate
```

## Python helpers (automation)

Same logic as CLI — import from the package:

```python
from security_coach.backup import backup_database, integrity_check, restore_database

backup_database(dest="/tmp/assessments-copy.db")
integrity_check()
restore_database("/tmp/assessments-copy.db", force=True)
```

## Operator checklist

- [ ] Backup before OS updates, manual `var/` edits, or migration experiments.
- [ ] Restrict filesystem permissions on `var/*.db` and backup copies.
- [ ] Do not commit `assessments.db` or backups to git.
- [ ] After restore, run `security-coach doctor` and spot-check one `status <id>`.

## Honesty

- Backup/restore is **file-level** SQLite tooling, not point-in-time replication.
- Restoring an older schema file still runs migrations on next connect when the app code is newer — plan upgrades using `CHANGELOG.md` migration notes.