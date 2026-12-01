"""Safe HTTP GET/HEAD probes — IP-pinned connections, scoped redirects, no fuzzing."""

from __future__ import annotations

import http.client
import socket
import ssl
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import HTTPHandler, HTTPSHandler, HTTPRedirectHandler, Request, build_opener


class _NoAutoRedirect(HTTPRedirectHandler):
    """Disable urllib auto-follow so we re-scope and re-pin every hop ourselves."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None

TIMEOUT_SECONDS = 10
MAX_REDIRECTS = 3
MAX_BODY_BYTES = 4096

SECURITY_HEADER_KEYS = (
    "strict-transport-security",
    "content-security-policy",
    "content-security-policy-report-only",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
    "x-xss-protection",
    "cache-control",
    "pragma",
    "x-robots-tag",
    "set-cookie",
    "www-authenticate",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "location",
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
)


class ScopeRedirectDenied(Exception):
    """Raised when a redirect target fails safety checks (SSRF/metadata/scheme)."""


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int | None = None, *, pinned_ip: str, **kwargs: Any) -> None:
        super().__init__(host, port, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ip: str,
        context: ssl.SSLContext | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(host, port, context=context, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        server_hostname = self.host
        context = self._context if self._context is not None else ssl.create_default_context()
        self.sock = context.wrap_socket(sock, server_hostname=server_hostname)


class _PinnedHTTPHandler(HTTPHandler):
    def __init__(self, pinned_ip: str, debuglevel: int = 0) -> None:
        super().__init__(debuglevel=debuglevel)
        self.pinned_ip = pinned_ip

    def http_open(self, req):  # type: ignore[no-untyped-def]
        pinned = self.pinned_ip

        def factory(*args: Any, **kwargs: Any) -> _PinnedHTTPConnection:
            return _PinnedHTTPConnection(*args, pinned_ip=pinned, **kwargs)

        return self.do_open(factory, req)


class _PinnedHTTPSHandler(HTTPSHandler):
    def __init__(self, pinned_ip: str, context: ssl.SSLContext | None = None, debuglevel: int = 0) -> None:
        super().__init__(debuglevel=debuglevel, context=context)
        self.pinned_ip = pinned_ip

    def https_open(self, req):  # type: ignore[no-untyped-def]
        pinned = self.pinned_ip
        ctx = self._context

        def factory(*args: Any, **kwargs: Any) -> _PinnedHTTPSConnection:
            return _PinnedHTTPSConnection(*args, pinned_ip=pinned, context=ctx, **kwargs)

        return self.do_open(factory, req)


def _normalize_base(base_url: str) -> str:
    base = base_url.strip()
    if not base:
        raise ValueError("base_url is empty")
    parsed = urlparse(base)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("base_url must be http:// or https://")
    if not parsed.netloc:
        raise ValueError("base_url missing host")
    return base.rstrip("/") + "/"


def _security_headers(headers: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for key in SECURITY_HEADER_KEYS:
        val = headers.get(key)
        if val is not None:
            out[key] = val if isinstance(val, str) else str(val)
    return out


def _pick_pinned_ip(allowed_ips: tuple[str, ...]) -> str:
    # Prefer IPv4 for broader local-lab compatibility, else first validated IP.
    for ip in allowed_ips:
        if ":" not in ip:
            return ip
    return allowed_ips[0]


def _open_pinned(req: Request, pinned_ip: str, timeout: float):
    ctx = ssl.create_default_context()
    opener = build_opener(
        _NoAutoRedirect(),
        _PinnedHTTPHandler(pinned_ip),
        _PinnedHTTPSHandler(pinned_ip, context=ctx),
    )
    return opener.open(req, timeout=timeout)


def probe_url(
    base_url: str,
    path: str = "/",
    method: str = "GET",
    *,
    max_body_bytes: int | None = None,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """
    Safe probe: GET/HEAD only. Connects to DNS-validated pinned IPs (TOCTOU-safe).
    Redirect hops are re-scoped and re-pinned. Body capped. Timeout enforced.
    Shared ScopeGuard entry point for all automated checks.
    """
    method = method.upper().strip()
    if method not in ("GET", "HEAD"):
        return {
            "ok": False,
            "error": "method_not_allowed",
            "detail": "Only GET and HEAD are permitted (defensive evidence probes).",
        }
    body_cap = MAX_BODY_BYTES if max_body_bytes is None else max(0, min(int(max_body_bytes), MAX_BODY_BYTES))
    hdr_extra = {k: v for k, v in (extra_headers or {}).items() if k.lower() != "host"}

    try:
        base = _normalize_base(base_url)
    except ValueError as exc:
        return {"ok": False, "error": "invalid_base_url", "detail": str(exc)}

    raw_path = path or "/"
    # Reject absolute / scheme-bearing paths that urljoin would treat as a new host.
    parsed_path = urlparse(raw_path)
    if (
        "://" in raw_path
        or raw_path.startswith("//")
        or parsed_path.scheme
        or parsed_path.netloc
    ):
        return {
            "ok": False,
            "error": "invalid_path",
            "detail": "path must be a relative URL path under base_url (no scheme or host)",
        }
    if not raw_path.startswith("/"):
        raw_path = "/" + raw_path
    target = urljoin(base, raw_path.lstrip("/")) if raw_path != "/" else base.rstrip("/") + "/"
    # Defense: joined URL host must match base host
    try:
        base_host = (urlparse(base).hostname or "").lower()
        target_host = (urlparse(target).hostname or "").lower()
    except Exception:  # noqa: BLE001
        return {"ok": False, "error": "invalid_path", "detail": "could not parse joined URL"}
    if not target_host or target_host != base_host:
        return {
            "ok": False,
            "url": target,
            "error": "path_escapes_base_host",
            "detail": "path must stay on the same host as base_url",
        }

    from ..limits import acquire_probe_slot, release_probe_slot
    from ..scope import ScopeError, assert_in_scope

    if not acquire_probe_slot(timeout=TIMEOUT_SECONDS):
        return {
            "ok": False,
            "url": target,
            "error": "probe_concurrency_limit",
            "detail": "Too many concurrent probes",
        }

    redirects = 0
    current = target
    pinned_used: list[str] = []
    try:
        for _ in range(MAX_REDIRECTS + 1):
            try:
                decision = assert_in_scope(current)
            except ScopeError as exc:
                return {
                    "ok": False,
                    "url": current,
                    "error": "scope_denied" if redirects == 0 else "scope_redirect_denied",
                    "detail": str(exc),
                    "pinned_ips": pinned_used,
                }

            pinned_ip = _pick_pinned_ip(decision.allowed_ips)
            pinned_used.append(pinned_ip)

            # URL keeps the hostname so Host:/SNI stay correct; TCP connects to pinned_ip.
            headers = {
                "User-Agent": "security-coach/0.1 (authorized-assessment)",
                "Accept": "*/*",
                "ngrok-skip-browser-warning": "1",
            }
            headers.update(hdr_extra)
            req = Request(
                current,
                method=method,
                headers=headers,
            )

            try:
                with _open_pinned(req, pinned_ip, TIMEOUT_SECONDS) as resp:
                    status = int(getattr(resp, "status", None) or resp.getcode())
                    # Manual redirect handling so every hop is re-pinned.
                    if status in (301, 302, 303, 307, 308) and redirects < MAX_REDIRECTS:
                        loc = resp.headers.get("Location")
                        if not loc:
                            break
                        redirects += 1
                        next_url = urljoin(current, loc)
                        try:
                            assert_in_scope(next_url)
                        except ScopeError as exc:
                            return {
                                "ok": False,
                                "url": current,
                                "error": "scope_redirect_denied",
                                "detail": str(exc),
                                "pinned_ips": pinned_used,
                                "redirects": redirects,
                            }
                        current = next_url
                        continue

                    body_snip = ""
                    if method == "GET" and body_cap > 0:
                        raw = resp.read(body_cap)
                        try:
                            body_snip = raw.decode("utf-8", errors="replace")
                        except Exception:
                            body_snip = ""
                    return {
                        "ok": True,
                        "url": target,
                        "final_url": resp.geturl() if hasattr(resp, "geturl") else current,
                        "status": status,
                        "redirects": redirects,
                        "security_headers": _security_headers(resp.headers),
                        "content_type": resp.headers.get("Content-Type"),
                        "body_snip": body_snip,
                        "body_bytes_read": len(body_snip.encode("utf-8", errors="ignore")) if body_snip else 0,
                        "pinned_ip": pinned_ip,
                        "allowed_ips": list(decision.allowed_ips),
                    }
            except HTTPError as exc:
                # HTTPError for 4xx/5xx — treat as successful evidence probe.
                if exc.code in (301, 302, 303, 307, 308) and redirects < MAX_REDIRECTS:
                    loc = (exc.headers or {}).get("Location")
                    if loc:
                        redirects += 1
                        next_url = urljoin(current, loc)
                        try:
                            assert_in_scope(next_url)
                        except ScopeError as e:
                            return {
                                "ok": False,
                                "url": current,
                                "error": "scope_redirect_denied",
                                "detail": str(e),
                                "pinned_ips": pinned_used,
                                "redirects": redirects,
                            }
                        current = next_url
                        continue
                headers = exc.headers or {}
                body_snip = ""
                if method == "GET" and body_cap > 0:
                    try:
                        body_snip = (exc.read(body_cap) or b"").decode("utf-8", errors="replace")
                    except Exception:
                        body_snip = ""
                return {
                    "ok": True,
                    "url": target,
                    "final_url": current,
                    "status": int(exc.code),
                    "redirects": redirects,
                    "security_headers": _security_headers(headers),
                    "content_type": headers.get("Content-Type") if headers else None,
                    "body_snip": body_snip,
                    "body_bytes_read": len(body_snip.encode("utf-8", errors="ignore")) if body_snip else 0,
                    "pinned_ip": pinned_ip,
                    "allowed_ips": list(decision.allowed_ips),
                }
            except URLError as exc:
                reason = exc.reason if hasattr(exc, "reason") else exc
                if isinstance(reason, ScopeRedirectDenied):
                    return {
                        "ok": False,
                        "url": current,
                        "error": "scope_redirect_denied",
                        "detail": str(reason),
                        "pinned_ips": pinned_used,
                    }
                return {
                    "ok": False,
                    "url": current,
                    "error": "url_error",
                    "detail": str(reason),
                    "pinned_ips": pinned_used,
                }
            except TimeoutError:
                return {
                    "ok": False,
                    "url": current,
                    "error": "timeout",
                    "detail": f"{TIMEOUT_SECONDS}s",
                    "pinned_ips": pinned_used,
                }
            except ScopeRedirectDenied as exc:
                return {
                    "ok": False,
                    "url": current,
                    "error": "scope_redirect_denied",
                    "detail": str(exc),
                    "pinned_ips": pinned_used,
                }
            except Exception as exc:  # noqa: BLE001
                return {
                    "ok": False,
                    "url": current,
                    "error": "probe_failed",
                    "detail": str(exc),
                    "pinned_ips": pinned_used,
                }

        return {
            "ok": False,
            "url": target,
            "error": "too_many_redirects",
            "detail": f"Exceeded {MAX_REDIRECTS} redirects",
            "pinned_ips": pinned_used,
            "redirects": redirects,
        }
    finally:
        release_probe_slot()


def scoped_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    max_body_bytes: int | None = 2048,
    allow_methods: tuple[str, ...] = ("GET", "HEAD", "OPTIONS", "POST"),
) -> dict[str, Any]:
    """
    Scoped + IP-pinned request for gated modules (auth/API).
    POST allowed only when caller opts in via allow_methods; still no exploit payloads.
    """
    method = method.upper().strip()
    if method not in allow_methods:
        return {"ok": False, "error": "method_not_allowed", "detail": f"{method} not permitted"}
    if method == "POST" and body is not None and len(body) > 8192:
        return {"ok": False, "error": "body_too_large", "detail": "POST body capped at 8KiB"}

    from ..limits import acquire_probe_slot, release_probe_slot
    from ..scope import ScopeError, assert_in_scope

    if not acquire_probe_slot(timeout=TIMEOUT_SECONDS):
        return {"ok": False, "error": "probe_concurrency_limit", "detail": "Too many concurrent probes"}

    body_cap = MAX_BODY_BYTES if max_body_bytes is None else max(0, min(int(max_body_bytes), MAX_BODY_BYTES))
    current = url
    redirects = 0
    try:
        while True:
            try:
                decision = assert_in_scope(current)
            except ScopeError as exc:
                return {
                    "ok": False,
                    "url": current,
                    "error": "scope_denied" if redirects == 0 else "scope_redirect_denied",
                    "detail": str(exc),
                    "redirects": redirects,
                }
            pinned = _pick_pinned_ip(decision.allowed_ips)
            hdrs = {
                "User-Agent": "security-coach/0.1 (authorized-assessment)",
                "Accept": "*/*",
                "ngrok-skip-browser-warning": "1",
            }
            for k, v in (headers or {}).items():
                if k.lower() == "host":
                    continue
                hdrs[k] = v
            # Only send body on the first hop for POST; redirects become GET-like without body.
            data = body if method in ("POST", "PUT", "PATCH") and redirects == 0 else None
            req_method = method if redirects == 0 else ("GET" if method == "POST" else method)
            if req_method not in allow_methods and req_method != "GET":
                return {
                    "ok": False,
                    "url": current,
                    "error": "method_not_allowed",
                    "detail": f"{req_method} not permitted after redirect",
                }
            req = Request(current, data=data, method=req_method, headers=hdrs)
            try:
                with _open_pinned(req, pinned, TIMEOUT_SECONDS) as resp:
                    status = int(getattr(resp, "status", None) or resp.getcode())
                    if status in (301, 302, 303, 307, 308) and redirects < MAX_REDIRECTS:
                        loc = resp.headers.get("Location")
                        if not loc:
                            break
                        next_url = urljoin(current, loc)
                        redirects += 1
                        try:
                            assert_in_scope(next_url)
                        except ScopeError as exc:
                            return {
                                "ok": False,
                                "url": next_url,
                                "error": "scope_redirect_denied",
                                "detail": str(exc),
                                "redirects": redirects,
                            }
                        current = next_url
                        continue
                    raw = b""
                    if req_method != "HEAD" and body_cap > 0:
                        raw = resp.read(body_cap)
                    try:
                        snip = raw.decode("utf-8", errors="replace")
                    except Exception:
                        snip = ""
                    return {
                        "ok": True,
                        "url": current,
                        "status": status,
                        "security_headers": _security_headers(resp.headers),
                        "content_type": resp.headers.get("Content-Type"),
                        "body_snip": snip,
                        "set_cookie": resp.headers.get("Set-Cookie"),
                        "pinned_ip": pinned,
                        "redirects": redirects,
                    }
            except HTTPError as exc:
                if exc.code in (301, 302, 303, 307, 308) and redirects < MAX_REDIRECTS:
                    loc = (exc.headers or {}).get("Location") if exc.headers else None
                    if loc:
                        next_url = urljoin(current, loc)
                        redirects += 1
                        try:
                            assert_in_scope(next_url)
                        except ScopeError as exc2:
                            return {
                                "ok": False,
                                "url": next_url,
                                "error": "scope_redirect_denied",
                                "detail": str(exc2),
                                "redirects": redirects,
                            }
                        current = next_url
                        continue
                raw = b""
                if req_method != "HEAD" and body_cap > 0:
                    try:
                        raw = exc.read(body_cap) or b""
                    except Exception:
                        raw = b""
                try:
                    snip = raw.decode("utf-8", errors="replace")
                except Exception:
                    snip = ""
                return {
                    "ok": True,
                    "url": current,
                    "status": int(exc.code),
                    "security_headers": _security_headers(exc.headers or {}),
                    "content_type": (exc.headers or {}).get("Content-Type") if exc.headers else None,
                    "body_snip": snip,
                    "set_cookie": (exc.headers or {}).get("Set-Cookie") if exc.headers else None,
                    "pinned_ip": pinned,
                    "redirects": redirects,
                }
            except URLError as exc:
                return {"ok": False, "url": current, "error": "url_error", "detail": str(exc.reason)}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "url": current, "error": "request_failed", "detail": str(exc)}
            if redirects >= MAX_REDIRECTS:
                return {
                    "ok": False,
                    "url": current,
                    "error": "too_many_redirects",
                    "detail": f"Exceeded {MAX_REDIRECTS} redirects",
                    "redirects": redirects,
                }
            break
    finally:
        release_probe_slot()
    return {"ok": False, "url": current, "error": "request_failed", "detail": "unreachable"}

def score_http_basics(base_url: str) -> dict[str, Any]:
    """Small fixed defensive checks (Pass / Fail / N/A)."""
    root = probe_url(base_url, "/")
    env = probe_url(base_url, "/.env")
    robots = probe_url(base_url, "/robots.txt")
    health = probe_url(base_url, "/api/health")

    def _hdr(probe: dict[str, Any], name: str) -> str | None:
        if not probe.get("ok"):
            return None
        return (probe.get("security_headers") or {}).get(name)

    try:
        scheme = urlparse(_normalize_base(base_url)).scheme
    except ValueError:
        scheme = ""
    https = "Pass" if scheme == "https" else ("Fail" if scheme == "http" else "N/A")

    if https != "Pass":
        hsts = "N/A"
    else:
        hsts = "Pass" if _hdr(root, "strict-transport-security") else "Fail"

    xrobots = (_hdr(root, "x-robots-tag") or "").lower()
    robots_body = (robots.get("body_snip") or "").lower() if robots.get("ok") else ""
    if "noindex" in xrobots or "none" in xrobots:
        noindex = "Pass"
    elif robots.get("ok") and robots.get("status") == 200 and "disallow:" in robots_body:
        noindex = "Pass"
    elif not root.get("ok"):
        noindex = "N/A"
    else:
        noindex = "Fail"

    env_status = env.get("status")
    env_body = (env.get("body_snip") or "") if env.get("ok") else ""
    env_l = env_body.lower()
    looks_html = "<html" in env_l or "<!doctype html" in env_l
    secretish = any(
        token in env_l
        for token in ("password=", "secret=", "api_key=", "database_url=", "aws_access")
    )
    if not env.get("ok"):
        env_leak = "N/A"
    elif env_status in (401, 403, 404, 405):
        env_leak = "Pass"
    elif env_status == 200 and looks_html and not secretish:
        env_leak = "Pass"
    elif env_status == 200 and secretish:
        env_leak = "Fail"
    elif env_status == 200:
        env_leak = "Fail"
    else:
        env_leak = "Pass"

    if not health.get("ok"):
        health_ok = "N/A"
    elif health.get("status") == 200:
        health_ok = "Pass"
    elif health.get("status") == 404:
        health_ok = "N/A"
    else:
        health_ok = "Fail"

    return {
        "base_url": base_url,
        "checks": {
            "HTTPS": https,
            "HSTS": hsts,
            "noindex": noindex,
            "env_leak": env_leak,
            "health_ok": health_ok,
        },
        "probes": {
            "/": {"ok": root.get("ok"), "status": root.get("status"), "error": root.get("error")},
            "/.env": {"ok": env.get("ok"), "status": env.get("status"), "error": env.get("error")},
            "/robots.txt": {
                "ok": robots.get("ok"),
                "status": robots.get("status"),
                "error": robots.get("error"),
            },
            "/api/health": {
                "ok": health.get("ok"),
                "status": health.get("status"),
                "error": health.get("error"),
            },
        },
        "note": "Evidence-only scoring. Connections use DNS-validated pinned IPs.",
    }
