"""Safe authenticated test identity model — never persist or report secrets."""

from __future__ import annotations

import hashlib
import os
import re
from typing import Any

from .auth_config import load_json_file

_SECRET_KEYS = frozenset(
    {
        "password",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "secret",
        "cookie",
        "authorization",
        "client_secret",
    }
)


def _fp(value: str | None) -> str | None:
    if not value:
        return None
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:16]


def cookie_name_and_fp(set_cookie: str | None) -> dict[str, Any]:
    """Return cookie name + value fingerprint only (never raw value)."""
    if not set_cookie:
        return {"name": None, "value_fp": None}
    name_part = str(set_cookie).split(";", 1)[0]
    if "=" not in name_part:
        return {"name": name_part.strip()[:80] or None, "value_fp": None}
    name, value = name_part.split("=", 1)
    return {"name": name.strip()[:80], "value_fp": _fp(value.strip())}


def redact_headers(headers: dict[str, str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        lk = k.lower()
        if lk in ("authorization", "cookie", "set-cookie", "proxy-authorization"):
            out[k] = "[redacted]"
        else:
            out[k] = v
    return out


def sanitize_identity(raw: dict[str, Any] | None, *, default_id: str = "identity") -> dict[str, Any]:
    """Public identity reference safe for evidence / reports."""
    if not isinstance(raw, dict):
        return {
            "identity_id": default_id,
            "role": None,
            "tenant_id": None,
            "capabilities": [],
            "has_auth_material": False,
        }
    identity_id = str(raw.get("identity_id") or raw.get("id") or raw.get("username") or default_id)[:80]
    role = raw.get("role") or raw.get("role_name")
    tenant_id = raw.get("tenant_id") or raw.get("tenant")
    caps = raw.get("capabilities") or raw.get("allowed_capabilities") or []
    if isinstance(caps, str):
        caps = [caps]
    has_material = bool(
        raw.get("token") or raw.get("cookie") or raw.get("password") or raw.get("api_key")
    )
    return {
        "identity_id": identity_id,
        "role": (str(role)[:80] if role else None),
        "tenant_id": (str(tenant_id)[:80] if tenant_id else None),
        "object_id": (str(raw["object_id"])[:80] if raw.get("object_id") is not None else None),
        "capabilities": [str(c)[:64] for c in list(caps)[:20]],
        "has_auth_material": has_material,
        "test_environment": bool(raw.get("test_environment", True)),
    }


def load_identities_json(path: str | None) -> dict[str, Any]:
    """Load multi-identity config. Secrets stay in memory only."""
    if not path:
        return {}
    return load_json_file(path)


def merge_identity_config(
    *,
    identities_json: str | None = None,
    roles: dict[str, Any] | None = None,
    auth_config: dict[str, Any] | None = None,
    credentials: dict[str, Any] | None = None,
    confirm_test_accounts: bool = False,
    from_env: bool = True,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """
    Merge identities/roles/auth_config.

    Returns (credentials, roles, auth_config) with authorized_test_accounts flag set when confirmed.
    Environment (optional):
      SECURITY_COACH_AUTH_USER / SECURITY_COACH_AUTH_PASS / SECURITY_COACH_AUTH_TOKEN
      SECURITY_COACH_CONFIRM_TEST_ACCOUNTS=1
    """
    creds = dict(credentials or {})
    role_map = dict(roles or {})
    cfg = dict(auth_config or {})

    if identities_json:
        raw = load_identities_json(identities_json)
        if raw.get("authorized_test_accounts") is True:
            cfg["authorized_test_accounts"] = True
        if isinstance(raw.get("auth"), dict):
            for k in ("username", "password", "token"):
                if k in raw["auth"] and k not in creds:
                    creds[k] = raw["auth"][k]
        if isinstance(raw.get("identities"), dict):
            role_map.update(raw["identities"])
        elif isinstance(raw.get("roles"), dict):
            role_map.update(raw["roles"])
        for k in (
            "login_url",
            "logout_url",
            "protected_url",
            "admin_url",
            "object_url_template",
            "object_id_a",
            "object_id_b",
            "tenant_object_url_template",
            "tenant_id_a",
            "tenant_id_b",
            "api_base",
            "api_protected_path",
        ):
            if k in raw and k not in cfg:
                cfg[k] = raw[k]
        if isinstance(raw.get("tenants"), dict):
            cfg["tenants"] = raw["tenants"]

    if from_env:
        if not creds.get("username") and os.environ.get("SECURITY_COACH_AUTH_USER"):
            creds["username"] = os.environ["SECURITY_COACH_AUTH_USER"]
        if not creds.get("password") and os.environ.get("SECURITY_COACH_AUTH_PASS"):
            creds["password"] = os.environ["SECURITY_COACH_AUTH_PASS"]
        if not creds.get("token") and os.environ.get("SECURITY_COACH_AUTH_TOKEN"):
            creds["token"] = os.environ["SECURITY_COACH_AUTH_TOKEN"]
        if os.environ.get("SECURITY_COACH_CONFIRM_TEST_ACCOUNTS", "").strip().lower() in {
            "1",
            "true",
            "yes",
        }:
            confirm_test_accounts = True

    if confirm_test_accounts or cfg.get("authorized_test_accounts") is True:
        cfg["authorized_test_accounts"] = True

    return creds, role_map, cfg


def test_accounts_confirmed(auth_config: dict[str, Any] | None, roles: dict[str, Any] | None = None) -> bool:
    cfg = auth_config or {}
    if cfg.get("authorized_test_accounts") is True:
        return True
    if cfg.get("confirm_authorized_test_accounts") is True:
        return True
    if isinstance(roles, dict) and roles.get("authorized_test_accounts") is True:
        return True
    return False


def auth_prerequisites_report(
    *,
    allow_authenticated: bool,
    credentials: dict[str, Any] | None,
    roles: dict[str, Any] | None,
    auth_config: dict[str, Any] | None,
) -> dict[str, Any]:
    """Non-secret readiness report for CLI/MCP."""
    creds = credentials or {}
    role_map = roles or {}
    cfg = auth_config or {}
    identities = {
        key: sanitize_identity(val if isinstance(val, dict) else {}, default_id=str(key))
        for key, val in role_map.items()
        if key not in _SECRET_KEYS and isinstance(val, dict)
    }
    confirmed = test_accounts_confirmed(cfg, role_map)
    has_creds = bool(creds.get("username") or creds.get("token"))
    has_roles = bool(identities)
    tenants = cfg.get("tenants") if isinstance(cfg.get("tenants"), dict) else {}
    missing: list[str] = []
    if not allow_authenticated:
        missing.append("allow_authenticated")
    if not confirmed:
        missing.append("authorized_test_accounts_confirmation")
    if not has_creds and not has_roles:
        missing.append("credentials_or_roles")
    scenarios = {
        "login": bool(has_creds or any(i.get("has_auth_material") for i in identities.values())),
        "logout_invalidation": bool(cfg.get("logout_url") or cfg.get("protected_url")),
        "horizontal_idor": bool(
            (role_map.get("a") or identities.get("a"))
            and (cfg.get("object_url_template") or role_map.get("object_url_template"))
            and (cfg.get("object_id_b") or (role_map.get("b") or {}).get("object_id"))
        ),
        "vertical_admin": bool(
            (role_map.get("a") or role_map.get("low") or identities.get("a"))
            and (cfg.get("admin_url") or role_map.get("admin_url"))
        ),
        "tenant_isolation": bool(
            len(tenants) >= 2
            or (
                cfg.get("tenant_object_url_template")
                and (cfg.get("tenant_id_a") or (role_map.get("a") or {}).get("tenant_id"))
                and (cfg.get("tenant_id_b") or (role_map.get("b") or {}).get("tenant_id"))
                and (cfg.get("object_id_b") or (role_map.get("b") or {}).get("object_id"))
            )
        ),
    }
    return {
        "ok": allow_authenticated and confirmed and (has_creds or has_roles),
        "allow_authenticated": allow_authenticated,
        "authorized_test_accounts_confirmed": confirmed,
        "has_primary_credentials": has_creds,
        "identity_refs": identities,
        "tenant_ids": sorted(str(k) for k in tenants.keys())[:20],
        "config_paths_present": {
            "login_url": bool(cfg.get("login_url")),
            "logout_url": bool(cfg.get("logout_url")),
            "protected_url": bool(cfg.get("protected_url")),
            "admin_url": bool(cfg.get("admin_url")),
            "object_url_template": bool(cfg.get("object_url_template")),
            "tenant_object_url_template": bool(cfg.get("tenant_object_url_template")),
        },
        "scenario_readiness": scenarios,
        "missing": missing,
        "limitation": "Readiness only — does not prove authentication or authorization security",
    }


_OWNER_KEYS = re.compile(r"\b(owner_id|user_id|account_id|tenant_id|customer_id)\b", re.I)


def ownership_evidence(body_snip: str | None, *, expected_markers: list[str]) -> dict[str, Any]:
    """Detect whether response appears to disclose expected foreign ownership markers."""
    body = body_snip or ""
    hits = []
    for marker in expected_markers:
        m = str(marker).strip()
        if m and m in body:
            hits.append(m[:80])
    return {
        "ownership_keys_present": bool(_OWNER_KEYS.search(body)),
        "expected_marker_hits": hits[:8],
        "confirmed_foreign_resource": bool(hits),
        "body_fp": _fp(body) if body else None,
        "limitation": "Marker match is heuristic; absence of markers is inconclusive",
    }
