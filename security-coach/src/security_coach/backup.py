"""SQLite backup and restore helpers (Phase 8). Non-destructive."""

from __future__ import annotations

import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from security_coach.store import connect, db_path


def _now_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def backup_database(
    *,
    dest: str | Path | None = None,
    source: str | Path | None = None,
) -> dict:
    src = Path(source).expanduser().resolve() if source else db_path()
    if not src.is_file():
        return {"ok": False, "error": "db_missing", "path": str(src)}

    if dest:
        out = Path(dest).expanduser().resolve()
    else:
        out = src.parent / f"assessments-backup-{_now_stamp()}.db"

    out.parent.mkdir(parents=True, exist_ok=True)
    # Prefer SQLite backup API for consistency under readers
    src_conn = sqlite3.connect(str(src))
    dst_conn = sqlite3.connect(str(out))
    try:
        src_conn.backup(dst_conn)
        dst_conn.commit()
    finally:
        dst_conn.close()
        src_conn.close()
    # Integrity check on copy
    chk_conn = sqlite3.connect(str(out))
    try:
        row = chk_conn.execute("PRAGMA integrity_check").fetchone()
        ok = bool(row and str(row[0]).lower() == "ok")
    finally:
        chk_conn.close()
    return {
        "ok": ok,
        "source": str(src),
        "backup": str(out),
        "integrity_check": "ok" if ok else (row[0] if row else "failed"),
    }


def restore_database(
    backup_file: str | Path,
    *,
    dest: str | Path | None = None,
    force: bool = False,
) -> dict:
    bak = Path(backup_file).expanduser().resolve()
    if not bak.is_file():
        return {"ok": False, "error": "backup_missing", "path": str(bak)}
    target = Path(dest).expanduser().resolve() if dest else db_path()
    if target.exists() and not force:
        return {
            "ok": False,
            "error": "dest_exists",
            "detail": "Pass force=True / --force to overwrite existing database",
            "path": str(target),
        }
    # Validate backup before replace
    bak_conn = sqlite3.connect(str(bak))
    try:
        row = bak_conn.execute("PRAGMA integrity_check").fetchone()
        if not row or str(row[0]).lower() != "ok":
            return {"ok": False, "error": "backup_corrupt", "integrity": row[0] if row else None}
    finally:
        bak_conn.close()

    target.parent.mkdir(parents=True, exist_ok=True)
    # Safety copy of current DB if present
    safety = None
    if target.exists():
        safety = target.with_suffix(target.suffix + f".pre-restore-{_now_stamp()}")
        shutil.copy2(target, safety)

    shutil.copy2(bak, target)
    # Ensure migrations apply on next connect (explicit close for Windows file locks)
    conn = connect(target)
    try:
        ver_row = conn.execute(
            "SELECT MAX(version) FROM schema_migrations"
        ).fetchone()
        schema_ver = int(ver_row[0]) if ver_row and ver_row[0] is not None else 0
    finally:
        conn.close()
    return {
        "ok": True,
        "restored_to": str(target),
        "from_backup": str(bak),
        "safety_copy": str(safety) if safety else None,
        "schema_version": schema_ver,
    }


def integrity_check(*, path: str | Path | None = None) -> dict:
    p = Path(path).expanduser().resolve() if path else db_path()
    if not p.is_file():
        return {"ok": False, "error": "db_missing", "path": str(p)}
    conn = sqlite3.connect(str(p))
    try:
        row = conn.execute("PRAGMA integrity_check").fetchone()
        ok = bool(row and str(row[0]).lower() == "ok")
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            ).fetchall()
        ]
    finally:
        conn.close()
    return {
        "ok": ok,
        "path": str(p),
        "integrity_check": row[0] if row else None,
        "tables": tables,
    }
