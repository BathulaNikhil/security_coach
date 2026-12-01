"""Load auth/role/API config for gated modules (no secrets written to disk by us)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_json_file(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    p = Path(path).expanduser()
    if not p.is_file():
        raise FileNotFoundError(str(p))
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("auth JSON must be an object")
    return data


def build_credentials(
    *,
    username: str | None = None,
    password: str | None = None,
    token: str | None = None,
    auth_json: str | None = None,
) -> dict[str, Any]:
    creds: dict[str, Any] = {}
    if auth_json:
        raw = load_json_file(auth_json)
        creds.update({k: raw[k] for k in ("username", "password", "token") if k in raw})
    if username:
        creds["username"] = username
    if password:
        creds["password"] = password
    if token:
        creds["token"] = token
    return creds


def build_roles(
    *,
    role_a_json: str | None = None,
    role_b_json: str | None = None,
    roles_json: str | None = None,
) -> dict[str, Any]:
    roles: dict[str, Any] = {}
    if roles_json:
        raw = load_json_file(roles_json)
        if "a" in raw or "b" in raw:
            roles.update(raw)
        elif "roles" in raw and isinstance(raw["roles"], dict):
            roles.update(raw["roles"])
        else:
            roles.update(raw)
    if role_a_json:
        roles["a"] = load_json_file(role_a_json)
    if role_b_json:
        roles["b"] = load_json_file(role_b_json)
    return roles


def build_auth_config(
    *,
    login_url: str | None = None,
    logout_url: str | None = None,
    protected_url: str | None = None,
    admin_url: str | None = None,
    object_url_template: str | None = None,
    object_id_a: str | None = None,
    object_id_b: str | None = None,
    api_base: str | None = None,
    api_protected_path: str | None = None,
    api_post_path: str | None = None,
    api_cors_path: str | None = None,
    api_rate_path: str | None = None,
    tenant_object_url_template: str | None = None,
    tenant_id_a: str | None = None,
    tenant_id_b: str | None = None,
    authorized_test_accounts: bool = False,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cfg: dict[str, Any] = dict(extra or {})
    for key, val in (
        ("login_url", login_url),
        ("logout_url", logout_url),
        ("protected_url", protected_url),
        ("admin_url", admin_url),
        ("object_url_template", object_url_template),
        ("object_id_a", object_id_a),
        ("object_id_b", object_id_b),
        ("api_base", api_base),
        ("api_protected_path", api_protected_path),
        ("api_post_path", api_post_path),
        ("api_cors_path", api_cors_path),
        ("api_rate_path", api_rate_path),
        ("tenant_object_url_template", tenant_object_url_template),
        ("tenant_id_a", tenant_id_a),
        ("tenant_id_b", tenant_id_b),
    ):
        if val:
            cfg[key] = val
    if authorized_test_accounts:
        cfg["authorized_test_accounts"] = True
    return cfg
