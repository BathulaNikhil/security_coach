"""Target safety guard — http(s) + SSRF/metadata blocks + DNS/IP pinning.

No host allowlist / authorize ceremony. Operator runs the 206 checklist on
targets they maintain; cloud metadata and credential-in-URL remain blocked.
"""

from __future__ import annotations

import ipaddress
import os
import socket
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Iterator
from urllib.parse import urlparse

# Per-call override for private/loopback (default: allowed for OSS/local labs).
_allow_private_override: ContextVar[bool | None] = ContextVar(
    "security_coach_allow_private", default=None
)

_ALWAYS_BLOCKED_IPS = frozenset(
    {
        "169.254.169.254",
        "fd00:ec2::254",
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
    """Target URL fails safety checks (scheme / metadata / credentials-in-URL)."""


@dataclass
class ScopeDecision:
    ok: bool
    host: str
    reason: str
    port: int = 80
    scheme: str = "http"
    allowed_ips: tuple[str, ...] = field(default_factory=tuple)


def list_effective_allowlist() -> list[str]:
    """Deprecated — allowlist removed. Kept for API compatibility."""
    return []


def _allow_private() -> bool:
    """Private/loopback allowed unless explicitly denied via env or override."""
    override = _allow_private_override.get()
    if override is not None:
        return override
    # Default ON for open-source / local hardening. Set SECURITY_COACH_DENY_PRIVATE=1 to tighten.
    if os.environ.get("SECURITY_COACH_DENY_PRIVATE", "").strip() in ("1", "true", "yes"):
        return False
    if os.environ.get("SECURITY_COACH_ALLOW_PRIVATE", "").strip() in ("0", "false", "no"):
        return False
    return True


@contextmanager
def private_targets_allowed(enabled: bool = False) -> Iterator[None]:
    """
    Force private/loopback policy for this call stack.

    enabled=True  → allow private/loopback even if SECURITY_COACH_DENY_PRIVATE=1
    enabled=False → deny private/loopback for this call (honors --no-allow-private /
                    allow_private=False), regardless of ambient default-allow
    """
    token = _allow_private_override.set(bool(enabled))
    try:
        yield
    finally:
        _allow_private_override.reset(token)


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


def _is_metadata_ip(ip: ipaddress._BaseAddress) -> bool:  # type: ignore[name-defined]
    if str(ip) in _ALWAYS_BLOCKED_IPS:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        if str(ip.ipv4_mapped) in _ALWAYS_BLOCKED_IPS:
            return True
    return False


def _is_blocked_ip(ip: ipaddress._BaseAddress) -> bool:  # type: ignore[name-defined]
    if _is_metadata_ip(ip):
        return True
    check = ip
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        check = ip.ipv4_mapped
    if check.is_loopback or check.is_link_local or check.is_multicast or check.is_unspecified:
        return not _allow_private()
    if check.is_private:
        return not _allow_private()
    return False


def resolve_validated_ips(host: str, port: int) -> tuple[str, ...]:
    """Resolve host; block metadata (and private if DENY_PRIVATE)."""
    host = _canonicalize_host_token(host)
    try:
        lit = ipaddress.ip_address(host)
        if _is_blocked_ip(lit):
            raise ScopeError(f"IP {lit} is blocked by safety policy")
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
                f"Resolved IP {ip} is blocked (cloud metadata always blocked; "
                "private/loopback blocked when SECURITY_COACH_DENY_PRIVATE=1)"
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
    Validate target_url is http(s), no userinfo, not cloud-metadata.
    No host allowlist — 206 checklist assessment is the product gate.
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
        raise ScopeError(f"Host '{host}' is blocked by safety policy")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    allowed_ips = resolve_validated_ips(host, port)

    return ScopeDecision(
        ok=True,
        host=host,
        reason="safety_checks_ok",
        port=port,
        scheme=parsed.scheme,
        allowed_ips=allowed_ips,
    )
