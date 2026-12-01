"""Accurate, defensive evaluation helpers for probe findings (no exploit logic)."""

from __future__ import annotations

import re
from typing import Any


def evaluate_csp(policy: str | None) -> dict[str, Any]:
    """
    Meaningful CSP check — presence alone is not enough.
    Returns status: pass | fail | weak, plus notes.
    """
    if not policy or not str(policy).strip():
        return {"verdict": "fail", "reason": "missing", "notes": ["Content-Security-Policy absent"]}

    raw = str(policy).strip()
    lower = raw.lower()
    notes: list[str] = []
    weak = False

    if "default-src" not in lower and "script-src" not in lower:
        notes.append("Neither default-src nor script-src present")
        weak = True

    # Extremely permissive patterns
    if re.search(r"(?:^|;)\s*default-src\s+\*", lower) or re.search(
        r"(?:^|;)\s*script-src\s+\*", lower
    ):
        notes.append("default-src or script-src allows *")
        weak = True
    if "unsafe-inline" in lower and "nonce-" not in lower and "'sha" not in lower:
        notes.append("unsafe-inline without nonce/hash")
        weak = True
    if "unsafe-eval" in lower:
        notes.append("unsafe-eval present")
        weak = True

    if weak:
        return {"verdict": "weak", "reason": "permissive", "notes": notes, "policy": raw[:500]}
    return {"verdict": "pass", "reason": "meaningful", "notes": notes or ["CSP directives look purposeful"], "policy": raw[:500]}


def clickjacking_defense(headers: dict[str, str]) -> dict[str, Any]:
    """XFO and CSP frame-ancestors evaluated together."""
    xfo = (headers.get("x-frame-options") or "").strip()
    csp = headers.get("content-security-policy") or ""
    csp_l = csp.lower()
    has_fa = "frame-ancestors" in csp_l
    fa_none = bool(re.search(r"frame-ancestors[^;]*('none'|none)", csp_l))
    fa_self = bool(re.search(r"frame-ancestors[^;]*('self'|self)", csp_l))
    xfo_ok = xfo.upper() in ("DENY", "SAMEORIGIN")

    if xfo_ok or fa_none or fa_self:
        return {
            "verdict": "pass",
            "xfo": xfo or None,
            "frame_ancestors": has_fa,
            "detail": "Clickjacking defense via XFO and/or CSP frame-ancestors",
        }
    if has_fa:
        return {
            "verdict": "weak",
            "xfo": xfo or None,
            "frame_ancestors": True,
            "detail": "frame-ancestors present but not clearly restrictive",
        }
    return {
        "verdict": "fail",
        "xfo": xfo or None,
        "frame_ancestors": False,
        "detail": "Neither X-Frame-Options nor CSP frame-ancestors defense found",
    }


def evaluate_cors(headers: dict[str, str], *, set_cookie_present: bool) -> dict[str, Any]:
    """
    Wildcard ACAO is high risk mainly with credentials / cookies.
    Bare * without credentials is still a FAIL for APIs but medium severity.
    """
    acao = headers.get("access-control-allow-origin")
    if acao is None:
        return {"verdict": "na", "detail": "No ACAO on this response"}

    acac = (headers.get("access-control-allow-credentials") or "").lower()
    creds = acac == "true"
    wild = acao.strip() == "*"

    if wild and (creds or set_cookie_present):
        return {
            "verdict": "fail",
            "severity": "high",
            "detail": "ACAO * with credentials/cookies context",
            "acao": acao,
            "acac": acac or None,
        }
    if wild:
        return {
            "verdict": "fail",
            "severity": "medium",
            "detail": "ACAO is wildcard * (prefer explicit origins)",
            "acao": acao,
            "acac": acac or None,
        }
    return {"verdict": "pass", "detail": "ACAO is not wildcard", "acao": acao, "acac": acac or None}


_SESSIONISH = re.compile(
    r"(session|sess|sid|auth|token|jwt|refresh|csrf|login)", re.I
)


def evaluate_set_cookie(raw: str, *, https: bool) -> dict[str, Any]:
    """Evaluate cookie flags by cookie context (session-like vs others)."""
    # Multiple cookies may be joined; split on comma only when it looks like a new cookie.
    parts: list[str] = []
    buf = ""
    for piece in raw.split(","):
        if buf and "=" not in piece.split(";", 1)[0]:
            buf += "," + piece
        else:
            if buf:
                parts.append(buf.strip())
            buf = piece
    if buf:
        parts.append(buf.strip())

    issues: list[dict[str, Any]] = []
    reviewed = 0
    for cookie in parts:
        if "=" not in cookie:
            continue
        name = cookie.split("=", 1)[0].strip()
        attrs = cookie.lower()
        reviewed += 1
        sessionish = bool(_SESSIONISH.search(name))
        has_http = "httponly" in attrs
        has_secure = "secure" in attrs
        has_samesite = "samesite=" in attrs
        if sessionish and not has_http:
            issues.append({"name": name, "missing": "HttpOnly", "kind": "sessionish"})
        if https and not has_secure:
            issues.append({"name": name, "missing": "Secure", "kind": "https"})
        if sessionish and not has_samesite:
            issues.append({"name": name, "missing": "SameSite", "kind": "sessionish"})

    if reviewed == 0:
        return {"verdict": "na", "detail": "No parseable Set-Cookie"}
    if issues:
        return {
            "verdict": "fail",
            "detail": f"{len(issues)} cookie flag issue(s)",
            "issues": issues[:10],
            "reviewed": reviewed,
        }
    return {"verdict": "pass", "detail": "Cookie flags OK for reviewed cookies", "reviewed": reviewed}


def server_banner_risk(server: str | None) -> dict[str, Any]:
    """Informational unless a versioned banner suggests concrete fingerprint risk."""
    if not server:
        return {"verdict": "pass", "detail": "No Server header", "severity": "info"}
    if re.search(r"\d+\.\d+", server):
        return {
            "verdict": "fail",
            "detail": "Versioned Server banner increases fingerprinting risk",
            "server": server,
            "severity": "low",
        }
    return {
        "verdict": "pass",
        "detail": "Server header present without clear version (informational)",
        "server": server,
        "severity": "info",
        "informational": True,
    }


def redact_body_markers(body: str, *, limit: int = 120) -> dict[str, Any]:
    """Minimal exposure evidence — never store secret values."""
    lower = body.lower()
    markers = [
        name
        for name, tok in (
            ("password_key", "password="),
            ("secret_key", "secret="),
            ("api_key", "api_key="),
            ("database_url", "database_url="),
            ("aws", "aws_access"),
            ("private_key", "begin private key"),
            ("git_ref", "ref: refs/"),
        )
        if tok in lower
    ]
    looks_html = "<html" in lower or "<!doctype" in lower
    return {
        "length": len(body),
        "looks_html": looks_html,
        "secret_markers": markers,
        "preview_redacted": ("[html]" if looks_html else "[binary-or-text]")[:limit],
    }


def _body_fp(body_snip: str | None) -> str | None:
    import hashlib

    raw = body_snip or ""
    if not raw:
        return None
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:16]


def classify_access_response(
    status: int,
    *,
    body_snip: str | None = None,
    content_type: str | None = None,
    baseline_fps: set[str] | None = None,
) -> dict[str, Any]:
    """
    Classify protected-route responses.

    Status codes alone are not authorization proof on SPA soft-404 sites:
    - 401/403 → denied
    - 200 non-HTML / JSON → granted (likely data access)
    - 200 HTML matching SPA baseline → spa_soft_404 (inconclusive)
    - 200 other HTML → html_unconfirmed (inconclusive)
    - 404 → inconclusive (missing ≠ denied for authz)
    """
    ct = (content_type or "").lower()
    body = body_snip or ""
    lower = body.lower()
    looks_html = "text/html" in ct or "<html" in lower or "<!doctype" in lower
    looks_json = "application/json" in ct or body.lstrip().startswith(("{", "["))
    fp = _body_fp(body_snip)

    if status in (401, 403):
        return {"class": "denied", "status": status, "fp": fp}
    if status == 404:
        return {
            "class": "inconclusive",
            "status": status,
            "reason": "http_404_not_authz_proof",
            "fp": fp,
        }
    if status == 200:
        if looks_html and baseline_fps and fp and fp in baseline_fps:
            return {"class": "spa_soft_404", "status": status, "fp": fp}
        if looks_html and not looks_json:
            return {"class": "html_unconfirmed", "status": status, "fp": fp}
        return {
            "class": "granted",
            "status": status,
            "fp": fp,
            "looks_json": looks_json,
            "looks_html": looks_html,
        }
    return {
        "class": "inconclusive",
        "status": status,
        "reason": f"unexpected_status_{status}",
        "fp": fp,
    }
