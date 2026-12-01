"""Configuration model — file + env + safe defaults (Phase 8).

Precedence (highest wins):
1. Explicit function/CLI arguments
2. Environment variables (`SECURITY_COACH_*`)
3. Optional config file (`SECURITY_COACH_CONFIG` or `~/.security-coach/config.json`)
4. Built-in safe defaults

No embedded secrets. Credentials never live in this module.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from security_coach.catalog import package_root


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(1, int(raw))
    except ValueError:
        return default


@dataclass(frozen=True)
class CoachConfig:
    """Resolved runtime configuration (non-secret)."""

    db_path: Path
    data_dir: Path | None  # None = bundled catalogs
    deny_private: bool
    max_concurrent_probes: int
    max_concurrent_assessments: int
    log_level: str
    package_version: str

    def to_public_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["db_path"] = str(self.db_path)
        d["data_dir"] = str(self.data_dir) if self.data_dir else None
        return d


def _is_src_checkout() -> bool:
    """True only when running from a src-layout tree (not a site-packages install)."""
    import security_coach.catalog as _catalog

    # catalog.py → security_coach/ → src/ → <repo>/pyproject.toml
    here = Path(_catalog.__file__).resolve()
    root = here.parents[2]
    return (root / "pyproject.toml").is_file() and (root / "src" / "security_coach").is_dir()


def default_db_path() -> Path:
    """Safe default DB location.

    - ``SECURITY_COACH_DB`` if set
    - Src checkout / editable: ``<repo>/var/assessments.db``
    - Installed wheel: ``~/.security-coach/assessments.db`` (never site-packages / cwd)
    """
    env = os.environ.get("SECURITY_COACH_DB", "").strip()
    if env:
        return Path(env).expanduser().resolve()
    if _is_src_checkout():
        return (package_root() / "var" / "assessments.db").resolve()
    return (Path.home() / ".security-coach" / "assessments.db").resolve()


def _config_file_path() -> Path | None:
    env = os.environ.get("SECURITY_COACH_CONFIG", "").strip()
    if env:
        p = Path(env).expanduser().resolve()
        return p if p.is_file() else None
    default = Path.home() / ".security-coach" / "config.json"
    return default if default.is_file() else None


def _load_file_settings() -> dict[str, Any]:
    path = _config_file_path()
    if path is None:
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid config file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Config file must be a JSON object: {path}")
    # Never accept credential-shaped keys from file
    banned = {k for k in data if any(s in k.lower() for s in ("password", "secret", "token", "api_key", "credential"))}
    if banned:
        raise ValueError(f"Config file must not contain secret keys: {sorted(banned)}")
    return data


def load_config(*, db_path: str | Path | None = None) -> CoachConfig:
    """Load config with CLI override for db_path when provided."""
    from importlib.metadata import PackageNotFoundError, version

    try:
        pkg_ver = version("security-coach")
    except PackageNotFoundError:
        pkg_ver = "0.0.0+local"

    file_cfg = _load_file_settings()

    data_env = os.environ.get("SECURITY_COACH_DATA", "").strip()
    if data_env:
        data_dir = Path(data_env).expanduser().resolve()
    elif file_cfg.get("data_dir"):
        data_dir = Path(str(file_cfg["data_dir"])).expanduser().resolve()
    else:
        data_dir = None
    if data_dir is not None and not data_dir.is_dir():
        raise ValueError(f"SECURITY_COACH_DATA is not a directory: {data_dir}")

    # Deny private if either DENY_PRIVATE=1 or ALLOW_PRIVATE=0 (env overrides file)
    if "SECURITY_COACH_DENY_PRIVATE" in os.environ or "SECURITY_COACH_ALLOW_PRIVATE" in os.environ:
        deny = _env_bool("SECURITY_COACH_DENY_PRIVATE", False)
        if not _env_bool("SECURITY_COACH_ALLOW_PRIVATE", True):
            deny = True
    else:
        deny = bool(file_cfg.get("deny_private", False))

    if db_path is not None:
        resolved_db = Path(db_path).expanduser().resolve()
    elif os.environ.get("SECURITY_COACH_DB", "").strip():
        resolved_db = default_db_path()
    elif file_cfg.get("db_path"):
        resolved_db = Path(str(file_cfg["db_path"])).expanduser().resolve()
    else:
        resolved_db = default_db_path()

    if "SECURITY_COACH_LOG_LEVEL" in os.environ:
        level = os.environ.get("SECURITY_COACH_LOG_LEVEL", "INFO").strip().upper() or "INFO"
    else:
        level = str(file_cfg.get("log_level", "INFO")).strip().upper() or "INFO"
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        level = "INFO"

    probes_default = int(file_cfg.get("max_concurrent_probes", 8) or 8)
    assessments_default = int(file_cfg.get("max_concurrent_assessments", 4) or 4)

    return CoachConfig(
        db_path=resolved_db,
        data_dir=data_dir,
        deny_private=deny,
        max_concurrent_probes=_env_int("SECURITY_COACH_MAX_CONCURRENT_PROBES", max(1, probes_default)),
        max_concurrent_assessments=_env_int(
            "SECURITY_COACH_MAX_CONCURRENT_ASSESSMENTS", max(1, assessments_default)
        ),
        log_level=level,
        package_version=pkg_ver,
    )


def validate_config(cfg: CoachConfig) -> list[str]:
    """Return validation errors (empty = ok). Never includes secrets."""
    errors: list[str] = []
    parent = cfg.db_path.parent
    if parent.exists() and not parent.is_dir():
        errors.append(f"database parent is not a directory: {parent}")
    if cfg.data_dir is not None and not cfg.data_dir.is_dir():
        errors.append(f"data_dir missing: {cfg.data_dir}")
    if cfg.max_concurrent_probes < 1:
        errors.append("max_concurrent_probes must be >= 1")
    if cfg.max_concurrent_assessments < 1:
        errors.append("max_concurrent_assessments must be >= 1")
    return errors
