"""Owner-managed runtime allowlist — dynamic hosts without restarting the process.

Static sources (SECURITY_COACH_ALLOWLIST + data/allowlist.json) still apply.
Runtime entries persist under var/ next to the SQLite DB.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .catalog import package_root

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\.?$|"
    r"^(\d{1,3}\.){3}\d{1,3}$|"
    r"^[0-9a-f:]+$",
    re.IGNORECASE,
)
_ALWAYS_BLOCKED_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
)
_lock = threading.Lock()


def _runtime_path() -> Path:
    env = os.environ.get("SECURITY_COACH_RUNTIME_ALLOWLIST", "").strip()
    if env:
        path = Path(env).expanduser().resolve()
    else:
        db = os.environ.get("SECURITY_COACH_DB", "").strip()
        if db:
            path = Path(db).expanduser().resolve().parent / "allowlist.runtime.json"
        else:
            path = package_root() / "var" / "allowlist.runtime.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _canonicalize_host_token(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ip)
    except ValueError:
        return host


def _read_raw() -> dict[str, Any]:
    path = _runtime_path()
    if not path.is_file():
        return {"hosts": [], "entries": []}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"hosts": [], "entries": []}


def _write_raw(data: dict[str, Any]) -> None:
    path = _runtime_path()
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.replace(path)


def load_runtime_hosts() -> set[str]:
    raw = _read_raw()
    hosts: set[str] = set()
    for item in raw.get("hosts") or []:
        h = _canonicalize_host_token(str(item))
        if h:
            hosts.add(h)
    for entry in raw.get("entries") or []:
        h = _canonicalize_host_token(str(entry.get("host") or ""))
        if h:
            hosts.add(h)
    return hosts


def list_runtime_entries() -> list[dict[str, Any]]:
    raw = _read_raw()
    entries = list(raw.get("entries") or [])
    seen = {e.get("host") for e in entries}
    for h in raw.get("hosts") or []:
        ch = _canonicalize_host_token(str(h))
        if ch and ch not in seen:
            entries.append({"host": ch, "authorized_by": "unknown", "created_at": None})
    return sorted(entries, key=lambda e: e.get("host") or "")


def host_from_url_or_host(value: str) -> str:
    from .scope import ScopeError

    raw = (value or "").strip()
    if not raw:
        raise ScopeError("host/url is empty")
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme not in ("http", "https"):
            raise ScopeError("URL must use http:// or https://")
        if parsed.username or parsed.password:
            raise ScopeError("URL must not include userinfo credentials")
        host = _canonicalize_host_token(parsed.hostname or "")
    else:
        host = _canonicalize_host_token(raw)
    if not host:
        raise ScopeError("missing host")
    if host in _ALWAYS_BLOCKED_HOSTS:
        raise ScopeError(f"Host '{host}' is blocked by scope policy")
    if not _HOST_RE.match(host):
        raise ScopeError(f"Host '{host}' is not a valid hostname or IP")
    return host


def authorize_host(host_or_url: str, *, authorized_by: str) -> dict[str, Any]:
    """Persist a host authorization (idempotent). Owner-only at call sites."""
    host = host_from_url_or_host(host_or_url)
    with _lock:
        raw = _read_raw()
        entries = list(raw.get("entries") or [])
        hosts = {
            _canonicalize_host_token(str(h))
            for h in (raw.get("hosts") or [])
            if str(h).strip()
        }
        if host not in hosts:
            hosts.add(host)
            entries.append(
                {
                    "host": host,
                    "authorized_by": authorized_by,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
            )
            raw["hosts"] = sorted(hosts)
            raw["entries"] = entries
            _write_raw(raw)
            return {"ok": True, "host": host, "created": True}
        return {"ok": True, "host": host, "created": False}


def revoke_host(host_or_url: str) -> dict[str, Any]:
    host = host_from_url_or_host(host_or_url)
    with _lock:
        raw = _read_raw()
        hosts = {
            _canonicalize_host_token(str(h))
            for h in (raw.get("hosts") or [])
            if str(h).strip()
        }
        present = host in hosts or any(
            _canonicalize_host_token(str(e.get("host") or "")) == host
            for e in (raw.get("entries") or [])
        )
        if not present:
            return {"ok": True, "host": host, "removed": False}
        hosts.discard(host)
        raw["hosts"] = sorted(hosts)
        raw["entries"] = [
            e
            for e in (raw.get("entries") or [])
            if _canonicalize_host_token(str(e.get("host") or "")) != host
        ]
        _write_raw(raw)
        return {"ok": True, "host": host, "removed": True}
