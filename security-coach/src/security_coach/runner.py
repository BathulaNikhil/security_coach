"""Assessment runner — shared CLI/MCP engine."""

from __future__ import annotations

from typing import Any, Literal

from .allowlist_runtime import authorize_host
from .catalog_matrix import build_assessment_coverage, manual_guide_findings
from .checks.base import CheckContext, get_checks
from .coverage import build_catalog_coverage
from .models import Assessment
from .scope import ScopeError, assert_in_scope, private_targets_allowed
from .stack import detect_stack

AssessMode = Literal["auto", "full"]


def run_assessment(
    target_url: str,
    *,
    authorized_by: str,
    check_ids: list[str] | None = None,
    repo_path: str | None = None,
    authorize: bool = False,
    allow_private: bool = False,
    mode: AssessMode = "auto",
    include_manual_guides: bool | None = None,
    allow_authenticated: bool = False,
    credentials: dict[str, Any] | None = None,
    auth_config: dict[str, Any] | None = None,
    roles: dict[str, Any] | None = None,
    api_base: str | None = None,
    allow_lockout_probe: bool = False,
) -> Assessment:
    """
    mode=auto: automated probes only (+ coverage matrix for all 206).
    mode=full: also attaches guided MANUAL findings for uncovered catalog entries.
    """
    if authorize:
        authorize_host(target_url, authorized_by=authorized_by)

    if include_manual_guides is None:
        include_manual_guides = mode == "full"

    with private_targets_allowed(allow_private):
        assert_in_scope(target_url)
        if api_base:
            assert_in_scope(api_base if "://" in api_base else target_url)

        assessment = Assessment.new(target_url=target_url, authorized_by=authorized_by)
        ctx = CheckContext(
            target_url=target_url,
            allow_authenticated=allow_authenticated,
            credentials=credentials or {},
            auth_config=auth_config or {},
            roles=roles or {},
            api_base=api_base,
            allow_lockout_probe=allow_lockout_probe,
        )
        for check in get_checks(check_ids):
            finding = check.run(ctx)
            assessment.findings.append(finding)

        if include_manual_guides:
            assessment.findings.extend(manual_guide_findings(only_uncovered=True))

        assessment.compute_risk()
        if repo_path and str(repo_path).strip():
            assessment.stack = detect_stack(repo_path)

        assessment.meta["mode"] = mode
        assessment.meta["auth_tests_enabled"] = bool(allow_authenticated)
        assessment.meta["lockout_probe_enabled"] = bool(allow_lockout_probe)
        assessment.meta["login_url"] = (auth_config or {}).get("login_url")
        assessment.meta["api_base"] = api_base or (auth_config or {}).get("api_base")
        assessment.meta["probes_cached"] = list(ctx.probes.keys())
        assessment.meta["catalog_coverage"] = build_catalog_coverage(assessment.findings)
        assessment.meta["coverage_matrix"] = build_assessment_coverage(assessment.findings)
        cm = assessment.meta["coverage_matrix"]
        assessment.meta["layers"] = {
            "mvp_probes": sum(
                1 for f in assessment.findings if not str(f.check_id).startswith("manual.")
            ),
            "manual_guides": sum(
                1 for f in assessment.findings if str(f.check_id).startswith("manual.")
            ),
            "checklist_70": cm["checklist_70"]["summary"]["total"],
            "wstg_136": cm["wstg_136"]["summary"]["total"],
        }
        return assessment


def run_assessment_safe(
    target_url: str,
    *,
    authorized_by: str,
    check_ids: list[str] | None = None,
    repo_path: str | None = None,
    authorize: bool = False,
    allow_private: bool = False,
    mode: AssessMode = "auto",
    include_manual_guides: bool | None = None,
    allow_authenticated: bool = False,
    credentials: dict[str, Any] | None = None,
    auth_config: dict[str, Any] | None = None,
    roles: dict[str, Any] | None = None,
    api_base: str | None = None,
    allow_lockout_probe: bool = False,
) -> dict[str, Any]:
    try:
        a = run_assessment(
            target_url,
            authorized_by=authorized_by,
            check_ids=check_ids,
            repo_path=repo_path,
            authorize=authorize,
            allow_private=allow_private,
            mode=mode,
            include_manual_guides=include_manual_guides,
            allow_authenticated=allow_authenticated,
            credentials=credentials,
            auth_config=auth_config,
            roles=roles,
            api_base=api_base,
            allow_lockout_probe=allow_lockout_probe,
        )
        return {"ok": True, "assessment": a.to_dict()}
    except ScopeError as exc:
        return {"ok": False, "error": "scope_denied", "detail": str(exc)}
    except FileNotFoundError as exc:
        return {"ok": False, "error": "config_not_found", "detail": str(exc)}
    except ValueError as exc:
        return {"ok": False, "error": "invalid_config", "detail": str(exc)}
