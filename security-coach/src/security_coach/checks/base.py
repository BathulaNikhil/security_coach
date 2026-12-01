"""Plugin check registry — automated and manual-capable checks."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from ..models import ExecutionMode, Finding, Severity, Status


@dataclass
class CheckSpec:
    check_id: str
    title: str
    execution_mode: ExecutionMode = ExecutionMode.AUTOMATED
    checklist_ids: list[int] = field(default_factory=list)
    wstg_ids: list[str] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)
    safe_policy: str = "GET/HEAD evidence only; no exploit payloads"
    expected_evidence: list[str] = field(default_factory=list)
    default_severity: Severity = Severity.MEDIUM
    remediation: str = ""
    verification: str = ""
    category: str = ""


class Check(Protocol):
    spec: CheckSpec

    def run(self, ctx: "CheckContext") -> Finding: ...


class CheckContext:
    def __init__(
        self,
        target_url: str,
        probes: dict[str, Any] | None = None,
        *,
        allow_authenticated: bool = False,
        credentials: dict[str, Any] | None = None,
        auth_config: dict[str, Any] | None = None,
        roles: dict[str, Any] | None = None,
        api_base: str | None = None,
        allow_lockout_probe: bool = False,
        allow_api_probes: bool = False,
        openapi_path: str | None = None,
        allow_api_write_tests: bool = False,
        allow_browser: bool = False,
        prefer_playwright: bool = False,
    ) -> None:
        self.target_url = target_url.rstrip("/")
        self.probes = probes or {}
        self.allow_authenticated = allow_authenticated
        self.credentials = credentials or {}
        self.auth_config = auth_config or {}
        self.roles = roles or {}
        self.api_base = (api_base or "").rstrip("/") or None
        self.allow_lockout_probe = allow_lockout_probe
        # API module (incl. OPTIONS/POST) stays off unless explicitly enabled.
        self.allow_api_probes = bool(allow_api_probes) or bool(self.api_base)
        self.openapi_path = openapi_path or (self.auth_config.get("openapi_path") if self.auth_config else None)
        self.allow_api_write_tests = bool(
            allow_api_write_tests or self.auth_config.get("allow_api_write_tests")
        )
        self.allow_browser = bool(
            allow_browser or (self.auth_config.get("allow_browser") if self.auth_config else False)
        )
        self.prefer_playwright = bool(
            prefer_playwright
            or (self.auth_config.get("prefer_playwright") if self.auth_config else False)
        )
        self.openapi_inventory: dict[str, Any] | None = None
        # In-memory session only — never persist secrets to SQLite evidence.
        self.session: dict[str, Any] = {}

    def auth_gate_blocked(self, check_id: str, title: str) -> Finding | None:
        from ..auth_identities import test_accounts_confirmed

        if not self.allow_authenticated:
            return Finding(
                check_id=check_id,
                title=title,
                status=Status.BLOCKED,
                severity=Severity.INFO,
                detail="Requires --allow-authenticated and authorized test credentials/roles",
                evidence={"gate": "allow_authenticated"},
                execution_mode=ExecutionMode.AUTOMATED.value,
                affected=self.target_url,
            )
        if not test_accounts_confirmed(self.auth_config, self.roles):
            return Finding(
                check_id=check_id,
                title=title,
                status=Status.BLOCKED,
                severity=Severity.INFO,
                detail=(
                    "Confirm accounts are authorized test identities "
                    "(--confirm-test-accounts or authorized_test_accounts: true)"
                ),
                evidence={"gate": "authorized_test_accounts"},
                execution_mode=ExecutionMode.AUTOMATED.value,
                affected=self.target_url,
            )
        if self.credentials.get("username") or self.credentials.get("token") or self.roles:
            return None
        return Finding(
            check_id=check_id,
            title=title,
            status=Status.BLOCKED,
            severity=Severity.INFO,
            detail="Requires test credentials/roles after authentication gate is enabled",
            evidence={"gate": "credentials_or_roles"},
            execution_mode=ExecutionMode.AUTOMATED.value,
            affected=self.target_url,
        )

    def api_gate_blocked(self, check_id: str, title: str) -> Finding | None:
        if self.allow_api_probes:
            return None
        return Finding(
            check_id=check_id,
            title=title,
            status=Status.BLOCKED,
            severity=Severity.INFO,
            detail="Requires --allow-api-probes or explicit --api-base",
            evidence={"gate": "allow_api_probes"},
            execution_mode=ExecutionMode.AUTOMATED.value,
            affected=self.target_url,
        )

    def browser_gate_blocked(self, check_id: str, title: str) -> Finding | None:
        if self.allow_browser:
            return None
        return Finding(
            check_id=check_id,
            title=title,
            status=Status.BLOCKED,
            severity=Severity.INFO,
            detail="Requires --allow-browser (opt-in client-side / browser assessment)",
            evidence={"gate": "allow_browser"},
            execution_mode=ExecutionMode.AUTOMATED.value,
            affected=self.target_url,
        )


_REGISTRY: list[Any] = []
_LOADED = False


def register(check: Any) -> Any:
    instance = check() if isinstance(check, type) else check
    _REGISTRY.append(instance)
    return check


def all_checks() -> list[Any]:
    global _LOADED
    if not _LOADED:
        # Side-effect imports register probe plugins once.
        from . import (  # noqa: F401
            api,
            api_openapi,
            auth_session,
            authz,
            browser_client,
            business_logic,
            cookies,
            exposure,
            extra_unauth,
            headers,
            injection,
            methods,
            recon,
            tls_cert,
            transport,
        )

        _LOADED = True
    return list(_REGISTRY)


def get_checks(ids: list[str] | None = None) -> list[Any]:
    checks = all_checks()
    if not ids:
        return checks
    wanted = set(ids)
    return [
        c
        for c in checks
        if getattr(getattr(c, "spec", None), "check_id", None) in wanted
        or getattr(c, "check_id", None) in wanted
    ]
