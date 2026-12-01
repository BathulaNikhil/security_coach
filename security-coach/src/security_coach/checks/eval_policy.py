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


# Minimum max-age for a purposeful long-lived HSTS policy (180 days).
_HSTS_MIN_MAX_AGE = 15552000


def evaluate_hsts(header: str | None) -> dict[str, Any]:
    """Parse HSTS directives — missing ≠ weak ≠ purposeful."""
    if header is None or not str(header).strip():
        return {
            "verdict": "missing",
            "reason": "absent",
            "notes": ["Strict-Transport-Security absent"],
        }
    raw = str(header).strip()
    lower = raw.lower()
    notes: list[str] = []
    m = re.search(r"max-age\s*=\s*(\d+)", lower)
    if not m:
        return {
            "verdict": "malformed",
            "reason": "max_age_missing",
            "notes": ["HSTS present but max-age missing"],
            "raw": raw[:300],
        }
    max_age = int(m.group(1))
    include_sub = "includesubdomains" in lower
    preload = "preload" in lower
    if max_age < 1:
        return {
            "verdict": "weak",
            "reason": "max_age_zero",
            "max_age": max_age,
            "include_subdomains": include_sub,
            "preload": preload,
            "notes": ["max-age is zero"],
            "raw": raw[:300],
        }
    if max_age < _HSTS_MIN_MAX_AGE:
        notes.append(f"max-age={max_age} below {_HSTS_MIN_MAX_AGE} (180d) threshold")
        return {
            "verdict": "weak",
            "reason": "max_age_short",
            "max_age": max_age,
            "include_subdomains": include_sub,
            "preload": preload,
            "notes": notes,
            "raw": raw[:300],
            "limitation": "Does not verify browser preload-list membership",
        }
    if not include_sub:
        notes.append("includeSubDomains not set (optional but recommended)")
    if preload and not include_sub:
        notes.append("preload without includeSubDomains is invalid for preload lists")
        return {
            "verdict": "weak",
            "reason": "preload_without_includesubdomains",
            "max_age": max_age,
            "include_subdomains": include_sub,
            "preload": preload,
            "notes": notes,
            "raw": raw[:300],
        }
    notes.append(f"purposeful HSTS max-age={max_age}")
    return {
        "verdict": "pass",
        "reason": "purposeful",
        "max_age": max_age,
        "include_subdomains": include_sub,
        "preload": preload,
        "notes": notes,
        "raw": raw[:300],
        "limitation": "Does not verify browser preload-list membership",
    }


_SAFE_REFERRER = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
}


def evaluate_referrer_policy(header: str | None) -> dict[str, Any]:
    if header is None or not str(header).strip():
        return {"verdict": "missing", "notes": ["Referrer-Policy absent"]}
    raw = str(header).strip()
    # Multiple policies may be comma-separated; take tokens
    tokens = [t.strip().lower() for t in raw.split(",") if t.strip()]
    if not tokens:
        return {"verdict": "malformed", "notes": ["Referrer-Policy empty"], "raw": raw[:200]}
    unsafe = [t for t in tokens if t == "unsafe-url"]
    if unsafe:
        return {
            "verdict": "weak",
            "notes": ["unsafe-url leaks full URLs"],
            "tokens": tokens,
            "raw": raw[:200],
        }
    known = [t for t in tokens if t in _SAFE_REFERRER]
    if not known:
        return {
            "verdict": "weak",
            "notes": ["No recognized restrictive Referrer-Policy token"],
            "tokens": tokens,
            "raw": raw[:200],
        }
    return {
        "verdict": "pass",
        "notes": [f"Recognized policy token(s): {', '.join(known)}"],
        "tokens": tokens,
        "raw": raw[:200],
    }


def evaluate_permissions_policy(header: str | None) -> dict[str, Any]:
    if header is None or not str(header).strip():
        return {"verdict": "missing", "notes": ["Permissions-Policy absent"]}
    raw = str(header).strip()
    if "=" not in raw and "(" not in raw:
        return {
            "verdict": "malformed",
            "notes": ["Permissions-Policy present but no feature directives parsed"],
            "raw": raw[:300],
        }
    # Extremely permissive: feature=*
    if re.search(r"=\s*\*", raw):
        return {
            "verdict": "weak",
            "notes": ["At least one feature allows *"],
            "raw": raw[:300],
        }
    return {
        "verdict": "pass",
        "notes": ["Permissions-Policy has feature directives"],
        "raw": raw[:300],
        "limitation": "Does not prove browser enforcement of every feature",
    }


def evaluate_coop(header: str | None) -> dict[str, Any]:
    if header is None or not str(header).strip():
        return {"verdict": "missing", "notes": ["Cross-Origin-Opener-Policy absent"]}
    raw = str(header).strip().lower()
    if raw in {"same-origin", "same-origin-allow-popups", "unsafe-none"}:
        if raw == "unsafe-none":
            return {"verdict": "weak", "notes": ["COOP is unsafe-none"], "raw": raw}
        return {"verdict": "pass", "notes": [f"COOP={raw}"], "raw": raw}
    return {
        "verdict": "weak",
        "notes": ["COOP present but unrecognized value"],
        "raw": raw[:200],
    }


def evaluate_corp(header: str | None) -> dict[str, Any]:
    if header is None or not str(header).strip():
        return {"verdict": "missing", "notes": ["Cross-Origin-Resource-Policy absent"]}
    raw = str(header).strip().lower()
    if raw in {"same-origin", "same-site", "cross-origin"}:
        return {"verdict": "pass", "notes": [f"CORP={raw}"], "raw": raw}
    return {
        "verdict": "weak",
        "notes": ["CORP present but unrecognized value"],
        "raw": raw[:200],
    }


def evaluate_coep(header: str | None) -> dict[str, Any]:
    if header is None or not str(header).strip():
        return {"verdict": "missing", "notes": ["Cross-Origin-Embedder-Policy absent"]}
    raw = str(header).strip().lower()
    if raw in {"require-corp", "credentialless", "unsafe-none"}:
        if raw == "unsafe-none":
            return {"verdict": "weak", "notes": ["COEP is unsafe-none"], "raw": raw}
        return {"verdict": "pass", "notes": [f"COEP={raw}"], "raw": raw}
    return {
        "verdict": "weak",
        "notes": ["COEP present but unrecognized value"],
        "raw": raw[:200],
    }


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


_PREFERENCEISH = re.compile(r"(theme|lang|locale|cookieconsent|prefs|ui_)", re.I)


def evaluate_set_cookie(raw: str, *, https: bool) -> dict[str, Any]:
    """Evaluate cookie flags by cookie context (session-like vs preference vs unknown).

    Never returns cookie values — names and attributes only.
    """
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
    summaries: list[dict[str, Any]] = []
    for cookie in parts:
        if "=" not in cookie:
            continue
        name = cookie.split("=", 1)[0].strip()[:80]
        attr_parts = [p.strip() for p in cookie.split(";")[1:]]
        attrs = cookie.lower()
        reviewed += 1
        sessionish = bool(_SESSIONISH.search(name))
        preference = bool(_PREFERENCEISH.search(name))
        purpose = "session_or_auth" if sessionish else ("preference" if preference else "unknown")
        has_http = "httponly" in attrs
        has_secure = "secure" in attrs
        samesite = None
        m_ss = re.search(r"samesite\s*=\s*([^\s;]+)", attrs)
        if m_ss:
            samesite = m_ss.group(1)
        domain = next((p.split("=", 1)[1].strip()[:80] for p in attr_parts if p.lower().startswith("domain=")), None)
        path = next((p.split("=", 1)[1].strip()[:80] for p in attr_parts if p.lower().startswith("path=")), None)
        max_age = next((p.split("=", 1)[1].strip() for p in attr_parts if p.lower().startswith("max-age=")), None)
        prefix = "__Host-" if name.startswith("__Host-") else ("__Secure-" if name.startswith("__Secure-") else None)
        summaries.append(
            {
                "name": name,
                "purpose": purpose,
                "secure": has_secure,
                "httponly": has_http,
                "samesite": samesite,
                "domain": domain,
                "path": path,
                "max_age": max_age,
                "prefix": prefix,
            }
        )
        if prefix == "__Host-":
            if not has_secure or domain is not None or (path not in (None, "/")):
                issues.append({"name": name, "missing": "__Host-requirements", "kind": "prefix"})
        if prefix == "__Secure-" and not has_secure:
            issues.append({"name": name, "missing": "Secure", "kind": "prefix"})
        if sessionish and not has_http:
            issues.append({"name": name, "missing": "HttpOnly", "kind": "sessionish"})
        if sessionish and https and not has_secure:
            issues.append({"name": name, "missing": "Secure", "kind": "sessionish"})
        if not sessionish and https and not has_secure and purpose != "preference":
            # Unknown cookies on HTTPS still benefit from Secure; preference soft-check
            issues.append({"name": name, "missing": "Secure", "kind": "https"})
        if sessionish and not samesite:
            issues.append({"name": name, "missing": "SameSite", "kind": "sessionish"})
        if samesite and samesite.lower() == "none" and not has_secure:
            issues.append({"name": name, "missing": "Secure_for_SameSite_None", "kind": "samesite"})

    if reviewed == 0:
        return {"verdict": "na", "detail": "No parseable Set-Cookie"}
    if issues:
        return {
            "verdict": "fail",
            "detail": f"{len(issues)} cookie flag issue(s)",
            "issues": issues[:10],
            "cookies": summaries[:10],
            "reviewed": reviewed,
            "limitation": "Preference cookies are not held to full session-cookie requirements",
        }
    return {
        "verdict": "pass",
        "detail": "Cookie flags OK for reviewed cookies",
        "cookies": summaries[:10],
        "reviewed": reviewed,
        "limitation": "Preference cookies are not held to full session-cookie requirements",
    }


def evaluate_cache_control(header: str | None, *, pragma: str | None = None) -> dict[str, Any]:
    """Distinguish missing / caching-allowed / no-store style policies on a sample response."""
    cc = (header or "").strip()
    pr = (pragma or "").strip().lower()
    if not cc and pr != "no-cache":
        return {
            "verdict": "na",
            "notes": ["No Cache-Control on this public sample"],
            "limitation": "Unauthenticated document sample — not full browser-cache auth testing",
        }
    lower = cc.lower()
    directives = [d.strip() for d in lower.split(",") if d.strip()]
    if "no-store" in directives or any(d.startswith("no-store") for d in directives):
        return {
            "verdict": "pass",
            "notes": ["no-store present"],
            "directives": directives,
            "limitation": "Does not prove authenticated responses share this policy",
        }
    if "no-cache" in directives or pr == "no-cache":
        return {
            "verdict": "pass",
            "notes": ["no-cache / Pragma discourages storing"],
            "directives": directives,
            "limitation": "no-cache is weaker than no-store for sensitive responses",
        }
    if "private" in directives:
        return {
            "verdict": "weak",
            "notes": ["private without no-store — shared caches restricted but local store allowed"],
            "directives": directives,
        }
    if "public" in directives or any(d.startswith("max-age=") for d in directives):
        return {
            "verdict": "weak",
            "notes": ["Response appears cacheable (public/max-age)"],
            "directives": directives,
            "limitation": "Acceptable for static public assets; sensitive docs should use no-store",
        }
    return {
        "verdict": "pass",
        "notes": ["Cache-Control present"],
        "directives": directives,
    }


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
