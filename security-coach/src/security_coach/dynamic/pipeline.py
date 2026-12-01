"""Shared dynamic assessment pipeline (Mode A)."""

from __future__ import annotations

import logging
import time
from typing import Any, Literal  # noqa: F401 — Any used throughout

from ..catalog_matrix import manual_guide_findings
from ..checks.base import CheckContext, get_checks
from ..core.engine import (
    attach_lifecycle_meta,
    collect_evidence_from_findings,
    findings_to_canonical,
)
from ..core.lifecycle import AssessmentPhase, AssessmentRecord
from ..limits import (
    AssessmentBudget,
    acquire_assessment_slot,
    release_assessment_slot,
)
from ..models import Assessment, Finding, Severity, Status
from ..scope import ScopeError, assert_in_scope, private_targets_allowed
from ..secured import refresh_assessment_meta
from ..stack import detect_stack
from .profiles import probe_ids_for_profile, profile_description
from .registry import build_probe_registry

log = logging.getLogger("security_coach.dynamic")

AssessMode = Literal["auto", "full"]


def _safe_run_check(check: Any, ctx: CheckContext) -> Finding:
    """One failed probe must not crash the assessment."""
    check_id = getattr(getattr(check, "spec", None), "check_id", None) or getattr(
        check, "check_id", "unknown"
    )
    title = getattr(getattr(check, "spec", None), "title", None) or getattr(
        check, "title", check_id
    )
    try:
        finding = check.run(ctx)
        if finding is None:
            raise RuntimeError("probe returned None")
        return finding
    except Exception as exc:  # noqa: BLE001 — isolate probe faults
        log.exception("probe %s failed", check_id)
        return Finding(
            check_id=str(check_id),
            title=str(title),
            status=Status.ERROR,
            severity=Severity.MEDIUM,
            detail=f"probe_exception: {exc}"[:400],
            evidence={"error": "probe_exception", "detail": str(exc)[:200]},
            affected=ctx.target_url,
        )


def run_dynamic_assessment(
    target_url: str,
    *,
    authorized_by: str = "operator",
    profile: str = "comprehensive",
    check_ids: list[str] | None = None,
    repo_path: str | None = None,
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
    request_budget: int | None = None,
    cancel_flag: dict[str, bool] | None = None,
) -> Assessment:
    """
    TARGET → scope → DNS/IP → probes → evidence → evaluate → report.

    Profiles select probes; API/auth gates still apply. Not a penetration test.
    """
    if include_manual_guides is None:
        include_manual_guides = mode == "full"

    if not acquire_assessment_slot(timeout=30.0):
        raise RuntimeError("assessment_concurrency_limit")

    started = time.monotonic()
    registry = build_probe_registry()
    profile_ids = check_ids if check_ids is not None else probe_ids_for_profile(profile)
    budget = AssessmentBudget(max_requests=request_budget or _default_budget(profile))

    try:
        with private_targets_allowed(allow_private):
            assert_in_scope(target_url)
            if api_base:
                assert_in_scope(api_base if "://" in api_base else target_url)

            assessment = Assessment.new(target_url=target_url, authorized_by=authorized_by)
            cfg = dict(auth_config or {})
            if openapi_path:
                cfg.setdefault("openapi_path", openapi_path)
            if allow_api_write_tests:
                cfg["allow_api_write_tests"] = True
            if allow_browser:
                cfg["allow_browser"] = True
            if prefer_playwright:
                cfg["prefer_playwright"] = True
            ctx = CheckContext(
                target_url=target_url,
                allow_authenticated=allow_authenticated,
                credentials=credentials or {},
                auth_config=cfg,
                roles=roles or {},
                api_base=api_base,
                allow_lockout_probe=allow_lockout_probe,
                allow_api_probes=allow_api_probes,
                openapi_path=openapi_path or cfg.get("openapi_path"),
                allow_api_write_tests=allow_api_write_tests,
                allow_browser=allow_browser,
                prefer_playwright=prefer_playwright,
            )
            # Attach budget for probes that cooperate (optional attribute)
            ctx.budget = budget  # type: ignore[attr-defined]

            checks = get_checks(profile_ids)
            # Deterministic order by probe_id
            checks = sorted(
                checks,
                key=lambda c: getattr(getattr(c, "spec", None), "check_id", None)
                or getattr(c, "check_id", ""),
            )

            errors = 0
            for check in checks:
                if cancel_flag and cancel_flag.get("cancel"):
                    assessment.meta["cancelled"] = True
                    assessment.meta["partial"] = True
                    break
                if not budget.allow():
                    cid = getattr(getattr(check, "spec", None), "check_id", None) or getattr(
                        check, "check_id", "unknown"
                    )
                    assessment.findings.append(
                        Finding(
                            check_id=str(cid),
                            title=str(getattr(check, "title", cid)),
                            status=Status.BLOCKED,
                            severity=Severity.INFO,
                            detail="request_budget_exhausted",
                            evidence={"gate": "request_budget", "remaining": budget.remaining},
                            affected=target_url,
                        )
                    )
                    assessment.meta["partial"] = True
                    continue
                finding = _safe_run_check(check, ctx)
                if finding.status == Status.ERROR:
                    errors += 1
                assessment.findings.append(finding)
                budget.consume(1)

            if include_manual_guides and not (cancel_flag and cancel_flag.get("cancel")):
                assessment.findings.extend(manual_guide_findings(only_uncovered=True))

            assessment.compute_risk()
            if repo_path and str(repo_path).strip():
                assessment.stack = detect_stack(repo_path)

            # Persist gate/config for Phase 18 scenario replay — never store secrets.
            _safe_auth = {
                k: cfg[k]
                for k in (
                    "allow_browser",
                    "prefer_playwright",
                    "allow_api_write_tests",
                    "openapi_path",
                    "api_base",
                    "authorized_test_accounts",
                    "test_environment",
                    "isolated_test_environment",
                    "business_logic",
                    "sql_probe",
                    "path_traversal_fixture",
                    "browser_marker_param",
                    "browser_redirect_param",
                    "nosql_probe",
                    "fetch_script_bodies",
                )
                if k in cfg
            }
            assessment.meta.update(
                {
                    "mode": mode,
                    "profile": profile,
                    "profile_description": profile_description(profile),
                    "auth_tests_enabled": bool(allow_authenticated),
                    "allow_authenticated": bool(allow_authenticated),
                    "allow_browser": bool(ctx.allow_browser),
                    "api_probes_enabled": bool(ctx.allow_api_probes),
                    "lockout_probe_enabled": bool(allow_lockout_probe),
                    "login_url": (auth_config or {}).get("login_url"),
                    "api_base": api_base or (auth_config or {}).get("api_base"),
                    "openapi_path": openapi_path or cfg.get("openapi_path"),
                    "auth_config": _safe_auth,
                    "probes_cached": list(ctx.probes.keys()),
                    "kind": "url",
                    "engine": "dynamic",
                    "pipeline": "dynamic_v2",
                    "probe_registry_size": len(registry),
                    "probes_executed": len(
                        [f for f in assessment.findings if not str(f.check_id).startswith("manual.")]
                    ),
                    "probe_errors": errors,
                    "request_budget": {
                        "max": budget.max_requests,
                        "used": budget.used,
                        "remaining": budget.remaining,
                    },
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                }
            )
            if errors and errors < len(checks):
                assessment.meta["partial"] = True

            refresh_assessment_meta(assessment)

            record = AssessmentRecord.create(
                project_id="default",
                mode="url",
                target_metadata={"target_url": target_url, "profile": profile},
            )
            record.legacy_assessment_id = assessment.id
            if assessment.meta.get("cancelled"):
                record.phase = AssessmentPhase.CANCELLED
            elif assessment.meta.get("partial"):
                record.phase = AssessmentPhase.PARTIALLY_COMPLETED
            else:
                record.phase = AssessmentPhase.COMPLETED
            canonical = findings_to_canonical(assessment)
            evidence = collect_evidence_from_findings(
                record.id, assessment.findings, canonical
            )
            record.execution_summary = {
                "finding_count": len(canonical),
                "evidence_count": len(evidence),
                "profile": profile,
                "probe_errors": errors,
            }
            record.result_summary = {"secured": assessment.meta.get("secured")}
            attach_lifecycle_meta(record, assessment, canonical, evidence)
            refresh_assessment_meta(assessment)
            return assessment
    finally:
        release_assessment_slot()


def _default_budget(profile: str) -> int:
    p = (profile or "standard").lower()
    if p == "quick":
        return 40
    if p == "comprehensive":
        return 200
    return 100


def run_dynamic_assessment_safe(target_url: str, **kwargs: Any) -> dict[str, Any]:
    try:
        a = run_dynamic_assessment(target_url, **kwargs)
        return {"ok": True, "assessment": a.to_dict()}
    except ScopeError as exc:
        return {"ok": False, "error": "scope_denied", "detail": str(exc)}
    except ValueError as exc:
        return {"ok": False, "error": "invalid_config", "detail": str(exc)}
    except RuntimeError as exc:
        return {"ok": False, "error": "runtime", "detail": str(exc)}
