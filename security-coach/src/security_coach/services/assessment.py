"""Application service layer shared by CLI and MCP."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..attack_paths import explain_by_check_id
from ..attestation import attach_attestation, resolve_authorization_confirmed
from ..catalog import checklist_items, wstg_cases
from ..catalog_matrix import build_assessment_coverage, build_implementation_matrix
from ..catalog_validate import validate_catalogs
from ..core.comparison import build_unified_comparison
from ..core.evidence import redact_secrets
from ..manual_submit import list_pending_manual
from .responses import err, ok, paginate, unsupported
from ..remediate import markdown_report, remediation_for
from ..runner import run_assessment_safe
from ..secured import build_fix_queue, fix_guidance_for_ref
from ..static import run_repo_assessment_safe
from ..static.runner import run_project_assessment
from ..store import assessment_from_dict, get_assessment, list_assessments, save_assessment


def _redact_tree(value: Any) -> Any:
    """Recursively redact secret-like strings in nested evidence/finding payloads."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        return {str(k): _redact_tree(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_tree(v) for v in value]
    return value


def _compact(data: dict[str, Any]) -> dict[str, Any]:
    meta = data.get("meta") or {}
    cov = meta.get("catalog_coverage") or {}
    cm = meta.get("coverage_matrix") or {}
    return {
        "id": data.get("id"),
        "target_url": data.get("target_url"),
        "authorized_by": data.get("authorized_by"),
        "created_at": data.get("created_at"),
        "risk_score": data.get("risk_score"),
        "secured": meta.get("secured"),
        "mode": meta.get("mode"),
        "profile": meta.get("profile"),
        "kind": meta.get("kind"),
        "engine": meta.get("engine"),
        "findings_summary": data.get("summary") or {},
        "layers": meta.get("layers"),
        "checklist_70_summary": (cov.get("checklist_70") or {}).get("summary")
        or (cm.get("checklist_70") or {}).get("summary"),
        "wstg_136_summary": (cov.get("wstg_136") or {}).get("summary")
        or (cm.get("wstg_136") or {}).get("summary"),
        "limitations": [
            "Compact view — use get_findings / assessment_coverage for details",
            "Not a penetration test",
        ],
    }


def _persist_result(result: dict[str, Any], *, compact: bool = True) -> dict[str, Any]:
    if not result.get("ok") or not result.get("assessment"):
        return {
            "success": bool(result.get("ok")),
            "ok": bool(result.get("ok")),
            "error": result.get("error") or "assess_failed",
            "detail": result.get("detail") or "",
            "warnings": result.get("warnings") or [],
        }
    a = assessment_from_dict(result["assessment"])
    save_assessment(a)
    data = a.to_dict()
    return ok(
        assessment_id=a.id,
        status=(a.meta or {}).get("secured", {}).get("badge") or "unknown",
        summary=data.get("summary") or {},
        secured=(a.meta or {}).get("secured"),
        assessment=_compact(data) if compact else data,
        warnings=[],
        limitations=[
            "Uses shared engines only — MCP does not score independently",
        ],
    )


class AssessmentService:
    """Thin facade over runners / store / catalog — no engine duplication."""

    def assess_url(
        self,
        target_url: str,
        *,
        authorized_by: str = "operator",
        profile: str = "comprehensive",
        authorization_confirmed: bool | None = None,
        allow_private: bool = True,
        mode: str = "full",
        allow_api_probes: bool = False,
        api_base: str | None = None,
        allow_authenticated: bool = False,
        allow_lockout_probe: bool = False,
        credentials: dict[str, Any] | None = None,
        auth_config: dict[str, Any] | None = None,
        roles: dict[str, Any] | None = None,
        repo_path: str | None = None,
        openapi_path: str | None = None,
        allow_api_write_tests: bool = False,
        allow_browser: bool = False,
        prefer_playwright: bool = False,
        compact: bool = True,
        attestation_surface: str = "service",
    ) -> dict[str, Any]:
        confirmed, attestation = resolve_authorization_confirmed(
            authorization_confirmed,
            surface=attestation_surface if attestation_surface in ("cli", "mcp", "service") else "service",  # type: ignore[arg-type]
            operation="assess_url",
        )
        if not confirmed:
            return attach_attestation(
                err(
                    "authorization_required",
                    attestation.get("detail")
                    or "Set authorization_confirmed=true to assess a target you are authorized to test",
                ),
                attestation,
            )
        if mode not in ("auto", "full"):
            return err("invalid_mode", "use auto or full")
        if profile not in ("quick", "standard", "comprehensive"):
            return err("invalid_profile", "use quick|standard|comprehensive")
        cfg = dict(auth_config or {})
        # MCP/CLI may pass authorized_test_accounts inside auth_config
        result = run_assessment_safe(
            target_url,
            authorized_by=authorized_by,
            repo_path=repo_path,
            allow_private=allow_private,
            mode=mode,  # type: ignore[arg-type]
            profile=profile,
            allow_authenticated=allow_authenticated,
            credentials=credentials,
            auth_config=cfg,
            roles=roles,
            api_base=api_base,
            allow_lockout_probe=allow_lockout_probe,
            allow_api_probes=allow_api_probes,
            openapi_path=openapi_path,
            allow_api_write_tests=allow_api_write_tests,
            allow_browser=allow_browser,
            prefer_playwright=prefer_playwright,
        )
        return attach_attestation(_persist_result(result, compact=compact), attestation)

    def assess_repo(
        self,
        repository_path: str,
        *,
        authorized_by: str = "operator",
        profile: str = "comprehensive",
        mode: str = "full",
        compact: bool = True,
    ) -> dict[str, Any]:
        # Path validation — resolve and require directory (walk already blocks traversal)
        try:
            root = Path(repository_path).expanduser().resolve(strict=False)
        except OSError as exc:
            return err("invalid_path", str(exc))
        if not root.exists():
            return err("repo_not_found", str(root))
        if not root.is_dir():
            return err("repo_not_directory", str(root))
        if profile not in ("quick", "standard", "comprehensive"):
            return err("invalid_profile", "use quick|standard|comprehensive")
        result = run_repo_assessment_safe(
            str(root), authorized_by=authorized_by, mode=mode, profile=profile  # type: ignore[arg-type]
        )
        return _persist_result(result, compact=compact)

    def assess_project(
        self,
        *,
        repository_path: str | None = None,
        target_url: str | None = None,
        authorized_by: str = "operator",
        profile: str = "comprehensive",
        authorization_confirmed: bool | None = None,
        allow_private: bool = True,
        allow_api_probes: bool = False,
        api_base: str | None = None,
        mode: str = "full",
        compact: bool = True,
        attestation_surface: str = "service",
    ) -> dict[str, Any]:
        confirmed, attestation = resolve_authorization_confirmed(
            authorization_confirmed,
            surface=attestation_surface if attestation_surface in ("cli", "mcp", "service") else "service",  # type: ignore[arg-type]
            operation="assess_project",
        )
        if target_url and not confirmed:
            return attach_attestation(
                err(
                    "authorization_required",
                    attestation.get("detail")
                    or "Set authorization_confirmed=true for URL assessment",
                ),
                attestation,
            )
        try:
            a = run_project_assessment(
                repo_path=repository_path,
                target_url=target_url,
                authorized_by=authorized_by,
                mode=mode,  # type: ignore[arg-type]
                profile=profile,
                allow_private=allow_private,
                api_base=api_base,
            )
        except ValueError as exc:
            return attach_attestation(err("invalid", str(exc)), attestation)
        except Exception as exc:  # noqa: BLE001
            return attach_attestation(err("assess_failed", str(exc)), attestation)
        a.meta = a.meta or {}
        a.meta["profile"] = profile
        save_assessment(a)
        data = a.to_dict()
        return attach_attestation(
            ok(
                assessment_id=a.id,
                status=(a.meta or {}).get("secured", {}).get("badge"),
                summary=data.get("summary") or {},
                secured=(a.meta or {}).get("secured"),
                engines=(a.meta or {}).get("engines"),
                engine_results=(a.meta or {}).get("engine_results"),
                engines_skipped=(a.meta or {}).get("engines_skipped"),
                assessment=_compact(data) if compact else data,
                warnings=[] if allow_api_probes or not api_base else [],
                limitations=[
                    "Combined assessment orchestrates shared static+dynamic engines",
                    "Engine results preserved independently; dedupe keeps provenance",
                ],
            ),
            attestation,
        )

    def get_status(self, assessment_id: str) -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return err("not_found", assessment_id)
        secured = (a.meta or {}).get("secured") or {}
        return ok(
            assessment_id=a.id,
            status=secured.get("badge") or "unknown",
            summary=a.to_dict().get("summary") or {},
            secured=secured,
            profile=(a.meta or {}).get("profile"),
            kind=(a.meta or {}).get("kind"),
            complete=bool(secured.get("assessment_complete", True)),
        )

    def get_findings(
        self,
        assessment_id: str,
        *,
        status: str | None = None,
        offset: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return err("not_found", assessment_id)
        rows = []
        for f in a.findings:
            if status and f.status.value.lower() != status.lower():
                continue
            rows.append(
                {
                    "check_id": f.check_id,
                    "title": f.title,
                    "status": f.status.value,
                    "severity": f.severity.value,
                    "detail": redact_secrets((f.detail or "")[:400]),
                    "affected": f.affected,
                    "fingerprint": (f.evidence or {}).get("fingerprint"),
                    "path": (f.evidence or {}).get("path"),
                    "line": (f.evidence or {}).get("line") or (f.evidence or {}).get("line_start"),
                }
            )
        page = paginate(rows, offset=offset, limit=limit)
        return ok(assessment_id=a.id, findings=page["items"], **{k: page[k] for k in page if k != "items"})

    def get_finding(self, assessment_id: str, check_id: str) -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return err("not_found", assessment_id)
        for f in a.findings:
            if f.check_id == check_id:
                d = _redact_tree(f.to_dict())
                return ok(assessment_id=a.id, finding=d)
        return err("finding_not_found", check_id)

    def explain_finding(self, assessment_id: str, check_id: str) -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return err("not_found", assessment_id)
        explained = explain_by_check_id(a.findings, check_id)
        rem = remediation_for(check_id) or {}
        return ok(
            assessment_id=a.id,
            check_id=check_id,
            attack_path=explained,
            remediation=rem or None,
            verification=rem.get("verify") if rem else None,
        )

    def get_evidence(self, assessment_id: str, check_id: str | None = None) -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return err("not_found", assessment_id)
        items = []
        for f in a.findings:
            if check_id and f.check_id != check_id:
                continue
            ev = _redact_tree(dict(f.evidence or {}))
            items.append(
                {
                    "check_id": f.check_id,
                    "status": f.status.value,
                    "evidence": ev,
                }
            )
        return ok(assessment_id=a.id, evidence=items, count=len(items))

    def get_remediation(self, ref: str) -> dict[str, Any]:
        rem = remediation_for(ref)
        if rem:
            return ok(ref=ref, remediation=rem)
        # catalog fix guidance fallback
        guide = fix_guidance_for_ref(ref)
        if guide.get("ok"):
            return ok(ref=ref, remediation=guide)
        return err("not_found", ref)

    def get_fix_queue(self, assessment_id: str, *, limit: int = 40) -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return err("not_found", assessment_id)
        return build_fix_queue(a, limit=limit)

    def get_verification_steps(self, ref: str) -> dict[str, Any]:
        rem = remediation_for(ref) or {}
        guide = fix_guidance_for_ref(ref)
        verify = rem.get("verify") or (guide.get("verification") if guide.get("ok") else None)
        if not verify:
            return err("not_found", f"No verification steps for {ref}")
        return ok(ref=ref, verification=verify, remediation=rem or None, guidance=guide if guide.get("ok") else None)

    def compare(self, assessment_a: str, assessment_b: str) -> dict[str, Any]:
        a = get_assessment(assessment_a)
        b = get_assessment(assessment_b)
        if not a or not b:
            return err("not_found", f"{assessment_a},{assessment_b}")
        unified = build_unified_comparison(
            a.to_dict(),
            b.to_dict(),
            assessment_a=assessment_a,
            assessment_b=assessment_b,
            risk_a=int(a.risk_score or 0),
            risk_b=int(b.risk_score or 0),
        )
        return ok(**{k: v for k, v in unified.items() if k != "ok"})

    def generate_report(self, assessment_id: str) -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return err("not_found", assessment_id)
        return ok(assessment_id=a.id, markdown=markdown_report(a), format="markdown")

    def export_assessment(self, assessment_id: str, *, format: str = "json") -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return err("not_found", assessment_id)
        fmt = (format or "json").lower()
        if fmt == "json":
            return ok(
                assessment_id=a.id,
                format="json",
                assessment=_redact_tree(a.to_dict()),
            )
        if fmt == "markdown":
            return ok(assessment_id=a.id, format="markdown", markdown=markdown_report(a))
        return unsupported("export_format", f"format={format}")

    def get_catalog(self, *, which: str = "all") -> dict[str, Any]:
        if which == "checklist":
            return ok(checklist_70=checklist_items())
        if which == "wstg":
            return ok(wstg_136=wstg_cases())
        return ok(
            checklist_70_count=len(checklist_items()),
            wstg_136_count=len(wstg_cases()),
            total_206=len(checklist_items()) + len(wstg_cases()),
            note="Use which=checklist|wstg for full item lists",
        )

    def get_control(self, catalog_ref: str) -> dict[str, Any]:
        from ..core.control_intelligence import get_control as intel_get

        intel = intel_get(catalog_ref)
        guide = fix_guidance_for_ref(catalog_ref)
        if not intel and not guide.get("ok"):
            return err("not_found", catalog_ref)
        return ok(control=intel or guide, fix_guidance=guide if guide.get("ok") else None)

    def get_coverage(self, assessment_id: str | None = None) -> dict[str, Any]:
        if assessment_id:
            a = get_assessment(assessment_id)
            if not a:
                return err("not_found", assessment_id)
            return ok(
                assessment_id=a.id,
                coverage=build_assessment_coverage(a.findings),
                secured=(a.meta or {}).get("secured"),
            )
        return ok(implementation_matrix=build_implementation_matrix())

    def get_control_coverage(self, assessment_id: str | None = None) -> dict[str, Any]:
        from .coverage_report import build_coverage_report

        return build_coverage_report(assessment_id=assessment_id)

    def get_coverage_breakdown(self, by: str = "automation") -> dict[str, Any]:
        from .coverage_report import build_coverage_report

        allowed = {
            "category",
            "stack",
            "engine",
            "source_catalog",
            "automation",
            "severity",
        }
        if by not in allowed:
            return err("invalid_by", f"by must be one of {sorted(allowed)}")
        return build_coverage_report(by=by)

    def get_control_evidence_policy(self, control_id: str) -> dict[str, Any]:
        from ..core.control_intelligence import control_evidence_policy

        result = control_evidence_policy(control_id)
        if not result.get("ok"):
            return err("not_found", control_id)
        return ok(**{k: v for k, v in result.items() if k != "ok"})

    def get_manual_procedure(self, control_id: str) -> dict[str, Any]:
        from ..manual_workflow import enrich_manual_procedure

        result = enrich_manual_procedure(control_id)
        if not result.get("ok"):
            return err("not_found", control_id)
        return ok(procedure=result)

    def get_control_applicability(
        self,
        control_id: str,
        *,
        repository_path: str | None = None,
    ) -> dict[str, Any]:
        from ..core.applicability import control_applicability

        result = control_applicability(control_id, repo_path=repository_path)
        if not result.get("ok"):
            return err("not_found", control_id)
        return ok(**{k: v for k, v in result.items() if k != "ok"})

    def validate_catalog(self) -> dict[str, Any]:
        result = validate_catalogs()
        return ok(validation=result, catalog_ok=bool(result.get("ok")))

    def pending_manual(self, assessment_id: str, *, offset: int = 0, limit: int = 40) -> dict[str, Any]:
        try:
            result = list_pending_manual(assessment_id)
        except KeyError:
            return err("not_found", assessment_id)
        pending = result.get("pending") or []
        page = paginate(pending, offset=offset, limit=limit)
        return ok(
            assessment_id=assessment_id,
            pending_count=result.get("pending_count"),
            pending=page["items"],
            offset=page["offset"],
            returned=page["returned"],
            has_more=page["has_more"],
        )

    def submit_manual(
        self,
        assessment_id: str,
        check_id: str,
        status: str,
        *,
        evidence: str = "",
        notes: str = "",
        submitted_by: str = "mcp",
        compact: bool = True,
    ) -> dict[str, Any]:
        # Preserve history marker before overwrite of finding status
        prior = get_assessment(assessment_id)
        if not prior:
            return err("not_found", assessment_id)
        history = list((prior.meta or {}).get("manual_history") or [])
        try:
            from ..manual_workflow import submit_manual_workflow

            a = submit_manual_workflow(
                assessment_id,
                check_id,
                status,
                evidence=evidence,
                notes=notes,
                submitted_by=submitted_by,
            )
        except KeyError as exc:
            return err("not_found", str(exc))
        except ValueError as exc:
            return err("invalid_manual", str(exc))
        # Compatibility: also keep flat history entries from prior Phase 4 shape
        history.extend(list((a.meta or {}).get("manual_history") or []))
        # dedupe while preserving order
        seen = set()
        compact_hist = []
        for row in history:
            marker = json.dumps(row, sort_keys=True, default=str)
            if marker in seen:
                continue
            seen.add(marker)
            compact_hist.append(row)
        a.meta = a.meta or {}
        a.meta["manual_history"] = compact_hist[-100:]
        save_assessment(a)
        data = a.to_dict()
        return ok(
            assessment_id=a.id,
            updated_check_id=check_id,
            workflow_state=((a.meta or {}).get("manual_history") or [{}])[-1:],
            assessment=_compact(data) if compact else data,
        )

    def list_recent(self, limit: int = 50) -> dict[str, Any]:
        return ok(items=list_assessments(limit=limit))

    def verify(
        self,
        assessment_id: str,
        *,
        authorized_by: str = "operator",
        allow_private: bool = True,
        authorization_confirmed: bool | None = None,
        compact: bool = True,
        attestation_surface: str = "service",
    ) -> dict[str, Any]:
        from ..scope import private_targets_allowed
        from ..verification.service import verification_service

        confirmed, attestation = resolve_authorization_confirmed(
            authorization_confirmed,
            surface=attestation_surface if attestation_surface in ("cli", "mcp", "service") else "service",  # type: ignore[arg-type]
            operation="verify_assessment",
        )
        try:
            with private_targets_allowed(allow_private):
                result = verification_service.verify_assessment(
                    assessment_id,
                    authorized_by=authorized_by,
                    authorization_confirmed=confirmed,
                    allow_private=allow_private,
                )
            if not result.get("ok"):
                return attach_attestation(
                    err(str(result.get("error") or "verify_failed"), str(result.get("detail") or "")),
                    attestation,
                )
            a = get_assessment(assessment_id)
            if not a:
                return attach_attestation(err("not_found", assessment_id), attestation)
            data = a.to_dict()
            return attach_attestation(
                ok(
                    assessment_id=a.id,
                    verification_id=result.get("verification_id"),
                    summary=result.get("summary"),
                    results=result.get("results"),
                    regressions=result.get("regressions"),
                    limitations=result.get("limitations"),
                    assessment=_compact(data) if compact else data,
                ),
                attestation,
            )
        except KeyError:
            return attach_attestation(err("not_found", assessment_id), attestation)
        except PermissionError as exc:
            return attach_attestation(err("authorization_required", str(exc)), attestation)
        except Exception as exc:  # noqa: BLE001
            return attach_attestation(err("verify_failed", str(exc)), attestation)

    def verify_finding(
        self,
        assessment_id: str,
        finding_id: str,
        *,
        authorized_by: str = "operator",
        authorization_confirmed: bool | None = None,
        allow_private: bool = True,
        attestation_surface: str = "service",
    ) -> dict[str, Any]:
        from ..verification.service import verification_service

        confirmed, attestation = resolve_authorization_confirmed(
            authorization_confirmed,
            surface=attestation_surface if attestation_surface in ("cli", "mcp", "service") else "service",  # type: ignore[arg-type]
            operation="verify_finding",
        )
        result = verification_service.verify_finding(
            assessment_id,
            finding_id,
            authorized_by=authorized_by,
            authorization_confirmed=confirmed,
            allow_private=allow_private,
        )
        return attach_attestation(result, attestation)

    def get_verification_plan(self, assessment_id: str, finding_id: str) -> dict[str, Any]:
        from ..verification.service import verification_service

        return verification_service.get_plan(assessment_id, finding_id)

    def get_verification_status(
        self, verification_id: str, *, assessment_id: str | None = None
    ) -> dict[str, Any]:
        from ..verification.service import verification_service

        return verification_service.get_status(verification_id, assessment_id=assessment_id)

    def get_verification_history(self, assessment_id: str, finding_id: str) -> dict[str, Any]:
        from ..verification.service import verification_service

        return verification_service.get_history(assessment_id, finding_id)

    def get_regressions(
        self, assessment_id: str, *, against_id: str | None = None
    ) -> dict[str, Any]:
        from ..verification.service import verification_service

        return verification_service.get_regressions(assessment_id, against_id=against_id)

    def get_verification_report(
        self, verification_id: str, *, assessment_id: str | None = None
    ) -> dict[str, Any]:
        from ..verification.service import verification_service

        return verification_service.get_report(verification_id, assessment_id=assessment_id)

    # --- Phase 6 risk intelligence (thin wrappers) ---

    def get_risk_overview(self, assessment_id: str, *, rebuild: bool = False) -> dict[str, Any]:
        from ..risk.service import get_risk_slice

        return get_risk_slice(assessment_id, slice_name="overview", rebuild=rebuild)

    def get_finding_risk(self, assessment_id: str, finding_id: str) -> dict[str, Any]:
        from ..risk.service import explain_finding_risk

        return explain_finding_risk(assessment_id, finding_id)

    def get_finding_confidence(self, assessment_id: str, finding_id: str) -> dict[str, Any]:
        from ..risk.service import explain_finding_risk

        result = explain_finding_risk(assessment_id, finding_id)
        if not result.get("ok"):
            return result
        return ok(
            assessment_id=assessment_id,
            finding_id=finding_id,
            confidence=result.get("confidence"),
        )

    def get_correlations(
        self, assessment_id: str, *, offset: int = 0, limit: int = 50, rebuild: bool = False
    ) -> dict[str, Any]:
        from ..risk.service import get_risk_slice

        return get_risk_slice(
            assessment_id, slice_name="correlations", offset=offset, limit=limit, rebuild=rebuild
        )

    def get_duplicate_groups(
        self, assessment_id: str, *, offset: int = 0, limit: int = 50, rebuild: bool = False
    ) -> dict[str, Any]:
        from ..risk.service import get_risk_slice

        return get_risk_slice(
            assessment_id, slice_name="duplicates", offset=offset, limit=limit, rebuild=rebuild
        )

    def get_attack_paths(
        self, assessment_id: str, *, offset: int = 0, limit: int = 50, rebuild: bool = False
    ) -> dict[str, Any]:
        from ..risk.service import get_risk_slice

        return get_risk_slice(
            assessment_id, slice_name="attack_paths", offset=offset, limit=limit, rebuild=rebuild
        )

    def get_remediation_priorities(
        self, assessment_id: str, *, offset: int = 0, limit: int = 50, rebuild: bool = False
    ) -> dict[str, Any]:
        from ..risk.service import get_risk_slice

        return get_risk_slice(
            assessment_id, slice_name="fix_priority", offset=offset, limit=limit, rebuild=rebuild
        )

    def explain_risk_score(self, assessment_id: str, finding_id: str) -> dict[str, Any]:
        return self.get_finding_risk(assessment_id, finding_id)

    def compare_risk_snapshots(self, old_id: str, new_id: str) -> dict[str, Any]:
        from ..risk.compare import compare_risk_snapshots
        from ..risk.service import build_risk_intelligence

        old_a = get_assessment(old_id)
        new_a = get_assessment(new_id)
        if not old_a or not new_a:
            return err("not_found", f"{old_id},{new_id}")
        old_intel = (old_a.meta or {}).get("risk_intelligence")
        new_intel = (new_a.meta or {}).get("risk_intelligence")
        if not old_intel:
            old_intel = build_risk_intelligence(old_a, persist=True)
        if not new_intel:
            new_intel = build_risk_intelligence(new_a, persist=True)
        result = compare_risk_snapshots(
            old_intel,
            new_intel,
            old_assessment=old_a.to_dict(),
            new_assessment=new_a.to_dict(),
        )
        return ok(**{k: v for k, v in result.items() if k != "ok"})


# Singleton used by MCP tools
service = AssessmentService()
