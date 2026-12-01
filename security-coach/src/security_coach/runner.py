"""Assessment runner — shared CLI/MCP engine (Mode A delegates to dynamic pipeline)."""

from __future__ import annotations

from typing import Any, Literal

from .dynamic.pipeline import run_dynamic_assessment, run_dynamic_assessment_safe
from .scope import ScopeError

AssessMode = Literal["auto", "full"]


def run_assessment(
    target_url: str,
    *,
    authorized_by: str = "operator",
    check_ids: list[str] | None = None,
    repo_path: str | None = None,
    authorize: bool = False,  # deprecated no-op (allowlist removed)
    allow_private: bool = True,
    mode: AssessMode = "full",
    include_manual_guides: bool | None = None,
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
    profile: str = "comprehensive",
) -> Any:
    """
    mode=auto: automated probes only (+ coverage matrix for all 206).
    mode=full: also attaches guided MANUAL findings for uncovered catalog entries.
    profile: quick | standard | comprehensive (Phase 2). Default comprehensive
    preserves full probe set; use quick/standard to narrow.
    """
    del authorize  # retained for call-site compatibility
    return run_dynamic_assessment(
        target_url,
        authorized_by=authorized_by,
        profile=profile,
        check_ids=check_ids,
        repo_path=repo_path,
        allow_private=allow_private,
        mode=mode,
        include_manual_guides=include_manual_guides,
        allow_authenticated=allow_authenticated,
        credentials=credentials,
        auth_config=auth_config,
        roles=roles,
        api_base=api_base,
        allow_lockout_probe=allow_lockout_probe,
        allow_api_probes=allow_api_probes,
        openapi_path=openapi_path,
        allow_api_write_tests=allow_api_write_tests,
        allow_browser=allow_browser,
        prefer_playwright=prefer_playwright,
    )


def run_assessment_safe(
    target_url: str,
    *,
    authorized_by: str = "operator",
    check_ids: list[str] | None = None,
    repo_path: str | None = None,
    authorize: bool = False,
    allow_private: bool = True,
    mode: AssessMode = "full",
    include_manual_guides: bool | None = None,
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
    profile: str = "comprehensive",
) -> dict[str, Any]:
    del authorize
    try:
        return run_dynamic_assessment_safe(
            target_url,
            authorized_by=authorized_by,
            profile=profile,
            check_ids=check_ids,
            repo_path=repo_path,
            allow_private=allow_private,
            mode=mode,
            include_manual_guides=include_manual_guides,
            allow_authenticated=allow_authenticated,
            credentials=credentials,
            auth_config=auth_config,
            roles=roles,
            api_base=api_base,
            allow_lockout_probe=allow_lockout_probe,
            allow_api_probes=allow_api_probes,
            openapi_path=openapi_path,
            allow_api_write_tests=allow_api_write_tests,
            allow_browser=allow_browser,
            prefer_playwright=prefer_playwright,
        )
    except ScopeError as exc:
        return {"ok": False, "error": "scope_denied", "detail": str(exc)}
