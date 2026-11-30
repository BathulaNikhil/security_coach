"""Authorized-scope guard — allowlist + blocked IPs + validated address pinning."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Iterator
from urllib.parse import urlparse

from .catalog import resolve_data_dir

# Per-call override so CLI/MCP need no SECURITY_COACH_ALLOW_PRIVATE env var.
_allow_private_override: ContextVar[bool | None] = ContextVar(
    "security_coach_allow_private", default=None
)

# Always-blocked cloud metadata / link-local service addresses (IPv4 + IPv6).
_ALWAYS_BLOCKED_IPS = frozenset(
    {
        "169.254.169.254",
        "fd00:ec2::254",
        "metadata.google.internal",  # hostname marker handled separately
    }
)
_ALWAYS_BLOCKED_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
)


class ScopeError(ValueError):
    """Target URL is outside authorized assessment scope."""


@dataclass
class ScopeDecision:
    ok: bool
    host: str
    reason: str
    port: int = 80
    scheme: str = "http"
    allowed_ips: tuple[str, ...] = field(default_factory=tuple)


def _load_allowlist_hosts() -> set[str]:
    hosts: set[str] = set()
    env = os.environ.get("SECURITY_COACH_ALLOWLIST", "").strip()
    if env:
        for part in env.split(","):
            h = part.strip().lower().rstrip(".")
            if h:
                hosts.add(_canonicalize_host_token(h))
    path = resolve_data_dir() / "allowlist.json"
    if path.is_file():
        raw = json.loads(path.read_text(encoding="utf-8"))
        for item in raw.get("hosts") or []:
            h = str(item).strip().lower().rstrip(".")
            if h:
                hosts.add(_canonicalize_host_token(h))
    # Owner-authorized dynamic hosts (dashboard/API) — no process restart required.
    from .allowlist_runtime import load_runtime_hosts

    hosts |= load_runtime_hosts()
    return hosts


def list_effective_allowlist() -> list[str]:
    return sorted(_load_allowlist_hosts())


def _allow_private() -> bool:
    override = _allow_private_override.get()
    if override is not None:
        return override
    return os.environ.get("SECURITY_COACH_ALLOW_PRIVATE", "").strip() in ("1", "true", "yes")


@contextmanager
def private_targets_allowed(enabled: bool = False) -> Iterator[None]:
    """
    When enabled=True, force-allow loopback/private for this call.
    When enabled=False, leave existing env/default policy unchanged (do not force-deny).
    """
    if not enabled:
        yield
        return
    token = _allow_private_override.set(True)
    try:
        yield
    finally:
        _allow_private_override.reset(token)


def _canonicalize_host_token(host: str) -> str:
    """Normalize IP literals (incl. IPv4-mapped IPv6) to canonical text form."""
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


def _host_matches(host: str, allow: set[str]) -> bool:
    host = _canonicalize_host_token(host)
    if host in allow:
        return True
    for a in allow:
        if host.endswith("." + a):
            return True
    return False


def _is_blocked_ip(ip: ipaddress._BaseAddress) -> bool:  # type: ignore[name-defined]
    if str(ip) in _ALWAYS_BLOCKED_IPS:
        return True
    # IPv4-mapped form of metadata
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        if str(ip.ipv4_mapped) in _ALWAYS_BLOCKED_IPS:
            return True
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return not _allow_private()
    if ip.is_private:
        return not _allow_private()
    return False


def resolve_validated_ips(host: str, port: int) -> tuple[str, ...]:
    """
    Resolve host and return only validated destination IPs.
    Raises ScopeError if DNS fails or any address is blocked (dual-homed SSRF).
    """
    host = _canonicalize_host_token(host)
    # Literal IP — no DNS, still validate.
    try:
        lit = ipaddress.ip_address(host)
        if _is_blocked_ip(lit):
            raise ScopeError(f"IP {lit} is blocked by scope policy")
        return (str(lit),)
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScopeError(f"DNS resolution failed for '{host}': {exc}") from exc

    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        ip_str = info[4][0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if _is_blocked_ip(ip):
            raise ScopeError(
                f"Resolved IP {ip} is private/loopback/link-local/metadata; "
                "set SECURITY_COACH_ALLOW_PRIVATE=1 for local lab targets "
                "(cloud metadata remains blocked)"
            )
        canon = str(ip)
        if canon not in seen:
            seen.add(canon)
            ips.append(canon)
    if not ips:
        raise ScopeError(f"No usable addresses for '{host}'")
    return tuple(ips)


def assert_in_scope(target_url: str) -> ScopeDecision:
    """
    Validate target_url is http(s), allowlisted, and not a blocked private/metadata target.
    Returns validated destination IPs for connection pinning (DNS TOCTOU mitigation).
    """
    raw = (target_url or "").strip()
    if not raw:
        raise ScopeError("target_url is empty")

    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise ScopeError("target_url must use http:// or https://")
    if parsed.username or parsed.password:
        raise ScopeError("target_url must not include userinfo credentials")
    host = _canonicalize_host_token(parsed.hostname or "")
    if not host:
        raise ScopeError("target_url missing host")
    if host in _ALWAYS_BLOCKED_HOSTS:
        raise ScopeError(f"Host '{host}' is blocked by scope policy")

    allow = _load_allowlist_hosts()
    if not allow:
        raise ScopeError(
            "No allowlist configured. Set SECURITY_COACH_ALLOWLIST or data/allowlist.json"
        )
    if not _host_matches(host, allow):
        raise ScopeError(f"Host '{host}' is not on the assessment allowlist")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    allowed_ips = resolve_validated_ips(host, port)

    return ScopeDecision(
        ok=True,
        host=host,
        reason="allowlisted",
        port=port,
        scheme=parsed.scheme,
        allowed_ips=allowed_ips,
    )
