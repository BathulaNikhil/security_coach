"""Phase 8 — config, logging, backup, package data, version sync."""

from __future__ import annotations

import logging
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from importlib import metadata
from importlib.resources import files as pkg_files
from pathlib import Path

import pytest

from security_coach.backup import backup_database, integrity_check, restore_database
from security_coach.catalog import bundled_data_dir
from security_coach.config import load_config, validate_config
from security_coach.logging_setup import RedactingFormatter, configure_logging
from security_coach.mcp.server import VERSION as MCP_VERSION
from security_coach.storage.migrations import migrate


def _pyproject_version() -> str:
    root = Path(__file__).resolve().parents[2]
    text = (root / "pyproject.toml").read_text(encoding="utf-8")
    for line in text.splitlines():
        if line.strip().startswith("version = "):
            return line.split("=", 1)[1].strip().strip('"')
    pytest.fail("version not found in pyproject.toml")


def test_load_config_defaults_and_validate():
    cfg = load_config()
    assert cfg.max_concurrent_probes >= 1
    assert cfg.max_concurrent_assessments >= 1
    assert validate_config(cfg) == []


def test_load_config_env_overrides(monkeypatch, tmp_path):
    db = tmp_path / "custom.db"
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setenv("SECURITY_COACH_DB", str(db))
    monkeypatch.setenv("SECURITY_COACH_DATA", str(data))
    monkeypatch.setenv("SECURITY_COACH_DENY_PRIVATE", "1")
    monkeypatch.setenv("SECURITY_COACH_ALLOW_PRIVATE", "0")
    monkeypatch.setenv("SECURITY_COACH_MAX_CONCURRENT_PROBES", "3")
    monkeypatch.setenv("SECURITY_COACH_MAX_CONCURRENT_ASSESSMENTS", "2")
    monkeypatch.setenv("SECURITY_COACH_LOG_LEVEL", "debug")

    cfg = load_config()
    assert cfg.db_path == db.resolve()
    assert cfg.data_dir == data.resolve()
    assert cfg.deny_private is True
    assert cfg.max_concurrent_probes == 3
    assert cfg.max_concurrent_assessments == 2
    assert cfg.log_level == "DEBUG"
    assert validate_config(cfg) == []


def test_load_config_rejects_bad_data_dir(monkeypatch, tmp_path):
    missing = tmp_path / "nope"
    monkeypatch.setenv("SECURITY_COACH_DATA", str(missing))
    with pytest.raises(ValueError, match="not a directory"):
        load_config()


def test_load_config_file_and_rejects_secrets(monkeypatch, tmp_path):
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        '{"deny_private": true, "log_level": "WARNING", "max_concurrent_probes": 5}',
        encoding="utf-8",
    )
    monkeypatch.setenv("SECURITY_COACH_CONFIG", str(cfg_path))
    monkeypatch.delenv("SECURITY_COACH_DENY_PRIVATE", raising=False)
    monkeypatch.delenv("SECURITY_COACH_ALLOW_PRIVATE", raising=False)
    monkeypatch.delenv("SECURITY_COACH_LOG_LEVEL", raising=False)
    monkeypatch.delenv("SECURITY_COACH_MAX_CONCURRENT_PROBES", raising=False)
    cfg = load_config()
    assert cfg.deny_private is True
    assert cfg.log_level == "WARNING"
    assert cfg.max_concurrent_probes == 5

    bad = tmp_path / "bad.json"
    bad.write_text('{"api_key": "nope"}', encoding="utf-8")
    monkeypatch.setenv("SECURITY_COACH_CONFIG", str(bad))
    with pytest.raises(ValueError, match="secret keys"):
        load_config()


def test_default_db_path_not_site_packages(monkeypatch, tmp_path):
    from security_coach.config import default_db_path

    monkeypatch.delenv("SECURITY_COACH_DB", raising=False)
    monkeypatch.chdir(tmp_path)
    # Simulate wheel install (not src/security_coach checkout)
    monkeypatch.setattr("security_coach.config._is_src_checkout", lambda: False)
    path = default_db_path()
    assert "site-packages" not in str(path).lower()
    assert path.name == "assessments.db"
    assert ".security-coach" in str(path)


def test_to_public_dict_has_no_secret_keys():
    cfg = load_config()
    pub = cfg.to_public_dict()
    forbidden = ("password", "secret", "token", "api_key", "credential", "private_key")
    for key in pub:
        low = key.lower()
        assert not any(f in low for f in forbidden), f"unexpected key in public config: {key}"


def test_configure_logging_uses_stderr_and_redacts():
    logger_name = "security_coach.test_phase8_stderr"
    log = logging.getLogger(logger_name)
    log.handlers.clear()
    log.setLevel(logging.NOTSET)

    configured = configure_logging("INFO", name=logger_name)
    assert configured is log
    assert any(
        isinstance(h, logging.StreamHandler) and h.stream is sys.stderr
        for h in log.handlers
    )

    fmt = RedactingFormatter("%(message)s")
    record = logging.LogRecord(
        name=logger_name,
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="api_key=abcdefghijklmnopqrstuvwxyz123456",
        args=(),
        exc_info=None,
    )
    rendered = fmt.format(record)
    assert "[REDACTED]" in rendered
    assert "abcdefghijklmnopqrstuvwxyz123456" not in rendered


def test_backup_restore_integrity_roundtrip():
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        live = base / "live.db"
        backup_path = base / "snap.db"

        conn = sqlite3.connect(str(live))
        migrate(conn)
        ts = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "INSERT INTO projects (id, name, created_at, meta) VALUES (?, ?, ?, ?)",
            ("proj-roundtrip", "Roundtrip", ts, "{}"),
        )
        conn.commit()
        conn.close()

        bak = backup_database(source=live, dest=backup_path)
        assert bak["ok"] is True
        assert backup_path.is_file()

        restored_db = base / "restored.db"
        restored = restore_database(backup_path, dest=restored_db, force=True)
        assert restored["ok"] is True

        ic = integrity_check(path=restored_db)
        assert ic["ok"] is True

        conn = sqlite3.connect(str(restored_db))
        row = conn.execute(
            "SELECT id, name FROM projects WHERE id = ?", ("proj-roundtrip",)
        ).fetchone()
        conn.close()
        assert row is not None
        assert row[0] == "proj-roundtrip"
        assert row[1] == "Roundtrip"


def test_bundled_catalog_files_resolvable():
    data_dir = bundled_data_dir()
    assert data_dir.is_dir()
    assert (data_dir / "checklist-70.json").is_file()
    assert (data_dir / "advisories-offline.json").is_file()

    via_resources = pkg_files("security_coach") / "data"
    assert (via_resources / "checklist-70.json").is_file()
    assert (via_resources / "advisories-offline.json").is_file()


def test_version_sync_mcp_and_pyproject():
    import security_coach

    py_ver = _pyproject_version()
    assert MCP_VERSION == py_ver
    assert security_coach.__version__ == py_ver
    cfg = load_config()
    try:
        meta_ver = metadata.version("security-coach")
    except metadata.PackageNotFoundError:
        meta_ver = "0.0.0+local"
    # Editable installs can drift until `pip install -e .` is refreshed; wheel installs must match.
    if meta_ver not in ("0.0.0+local", py_ver):
        pytest.skip(f"installed metadata {meta_ver!r} != {py_ver!r}; reinstall editable/wheel")
    assert cfg.package_version == meta_ver