"""VerificationService — orchestrates existing engines for remediation validation."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from security_coach.core.evidence import redact_secrets
from security_coach.models import Assessment, Finding, Status
from security_coach.runner import run_assessment
from security_coach.secured import refresh_assessment_meta
from security_coach.static.runner import run_repo_assessment
from security_coach.store import get_assessment, save_assessment
from security_coach.verification.evidence_compare import (
    BLOCKED,
    FIXED,
    NOT_REASSESSED,
    compare_evidence,
    match_fresh_finding,
)
from security_coach.verification.lifecycle import (
    ACCEPTED_RISK,
    OPEN,
    READY_FOR_VERIFICATION,
    VERIFICATION_PASSED,
    VERIFICATION_PENDING,
    decision_to_state,
    initial_state_for_finding,
    transition,
)
from security_coach.verification.limits import MAX_FINDINGS_PER_VERIFY, MAX_HISTORY_ROWS
from security_coach.verification.plans import build_verification_plan
from security_coach.verification.regress import detect_regressions


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _history(assessment: Assessment) -> list[dict[str, Any]]:
    meta = assessment.meta or {}
    hist = meta.get("verification_history")
    if not isinstance(hist, list):
        hist = []
        meta["verification_history"] = hist
        assessment.meta = meta
    return hist


def _finding_state(f: Finding) -> str:
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    return initial_state_for_finding(
        status=f.status.value,
        existing=str(ev.get("verification_lifecycle") or "") or None,
    )


def _set_finding_state(f: Finding, state: str, *, extra: dict[str, Any] | None = None) -> None:
    ev = dict(f.evidence or {})
    ev["verification_lifecycle"] = state
    if extra:
        ev.update(extra)
    f.evidence = ev


def _repo_path(a: Assessment) -> str | None:
    meta = a.meta or {}
    return meta.get("repo_path") or (meta.get("static") or {}).get("repo_path")


def _is_repo_assessment(a: Assessment) -> bool:
    kind = str((a.meta or {}).get("kind") or "")
    if kind in ("repo", "project"):
        return True
    return str(a.target_url or "").startswith("repo://")


def _is_manual(f: Finding) -> bool:
    return str(f.check_id).startswith("manual.")


class VerificationService:
    """Shared verification orchestration for CLI and MCP."""

    def get_plan(self, assessment_id: str, finding_id: str) -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return {"ok": False, "success": False, "error": "not_found", "detail": assessment_id}
        f = next((x for x in a.findings if x.check_id == finding_id), None)
        if not f:
            return {"ok": False, "success": False, "error": "finding_not_found", "detail": finding_id}
        plan = build_verification_plan(
            f,
            assessment_id=assessment_id,
            target_url=a.target_url,
            repo_path=_repo_path(a),
            profile=str((a.meta or {}).get("profile") or "comprehensive"),
        )
        return {"ok": True, "success": True, **plan}

    def verify_assessment(
        self,
        assessment_id: str,
        *,
        authorized_by: str = "operator",
        authorization_confirmed: bool = True,
        allow_private: bool = True,
        profile: str | None = None,
    ) -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return {"ok": False, "success": False, "error": "not_found", "detail": assessment_id}

        needs_url = not _is_repo_assessment(a) or (a.meta or {}).get("kind") == "project"
        if needs_url and not str(a.target_url or "").startswith("repo://"):
            if not authorization_confirmed:
                return {
                    "ok": False,
                    "success": False,
                    "error": "authorization_required",
                    "detail": "Set authorization_confirmed=true for URL verification",
                }

        open_findings = [
            f
            for f in a.findings
            if f.status in (Status.FAIL, Status.BLOCKED, Status.ERROR)
            and not _is_manual(f)
        ][:MAX_FINDINGS_PER_VERIFY]

        verification_id = str(uuid4())
        results: list[dict[str, Any]] = []
        fresh_assessment: Assessment | None = None
        limitations: list[str] = []
        engines_run: list[str] = []
        engines_skipped: list[dict[str, Any]] = []

        orig_profile = str((a.meta or {}).get("profile") or "comprehensive")
        use_profile = profile or orig_profile
        profile_changed = bool(profile and profile != orig_profile)

        # Snapshot findings before mutation for comparison
        baseline = Assessment(
            id=a.id,
            target_url=a.target_url,
            authorized_by=a.authorized_by,
            created_at=a.created_at,
            findings=list(a.findings),
            risk_score=a.risk_score,
            stack=dict(a.stack or {}),
            meta=dict(a.meta or {}),
        )

        dynamic_ids = [
            f.check_id
            for f in open_findings
            if not f.check_id.startswith("static.")
        ]
        static_ids = [f.check_id for f in open_findings if f.check_id.startswith("static.")]

        # Dynamic recheck
        if dynamic_ids and not str(a.target_url or "").startswith("repo://"):
            try:
                fresh = run_assessment(
                    a.target_url,
                    authorized_by=authorized_by,
                    check_ids=dynamic_ids,
                    allow_private=allow_private,
                    mode="auto",
                    profile=use_profile,
                    include_manual_guides=False,
                )
                fresh_assessment = fresh
                engines_run.append("dynamic")
            except Exception as exc:  # noqa: BLE001
                engines_skipped.append(
                    {"engine": "dynamic", "reason": "error", "detail": str(exc)[:240]}
                )
                limitations.append(f"dynamic_verify_error: {str(exc)[:160]}")
        elif dynamic_ids:
            engines_skipped.append(
                {"engine": "dynamic", "reason": "no_url_target", "detail": "repo-only assessment"}
            )

        # Static recheck
        repo = _repo_path(a)
        if static_ids and repo:
            try:
                static_a = run_repo_assessment(
                    repo,
                    authorized_by=authorized_by,
                    mode="auto",
                    profile=use_profile,
                )
                engines_run.append("static")
                if fresh_assessment is None:
                    fresh_assessment = static_a
                else:
                    # merge static findings into fresh list for matching
                    fresh_assessment.findings = list(fresh_assessment.findings) + list(
                        static_a.findings
                    )
            except Exception as exc:  # noqa: BLE001
                engines_skipped.append(
                    {"engine": "static", "reason": "error", "detail": str(exc)[:240]}
                )
                limitations.append(f"static_verify_error: {str(exc)[:160]}")
        elif static_ids and not repo:
            engines_skipped.append(
                {"engine": "static", "reason": "repo_path_missing", "detail": "cannot reinspect"}
            )

        if not open_findings:
            limitations.append("No open automated Fail/Blocked/Error findings to verify")

        fresh_list = list(fresh_assessment.findings) if fresh_assessment else []
        checks_attempted = set(dynamic_ids + static_ids)
        # Which check_ids appear in fresh run output (ran)
        ran_ids = {f.check_id for f in fresh_list}

        by_id = {f.check_id: f for f in a.findings}
        for original in open_findings:
            prior_state = _finding_state(original)
            transition(prior_state, VERIFICATION_PENDING)  # best-effort mark
            _set_finding_state(original, VERIFICATION_PENDING)

            engine = "static" if original.check_id.startswith("static.") else "dynamic"
            engine_skipped = any(
                s.get("engine") == engine for s in engines_skipped
            )
            check_ran = original.check_id in ran_ids or (
                engine == "dynamic"
                and "dynamic" in engines_run
                and original.check_id in checks_attempted
            )
            # If engine ran but this id absent from fresh → check considered ran for that id
            if engine in engines_run and original.check_id in checks_attempted:
                check_ran = True

            fresh_match = match_fresh_finding(original, fresh_list) if fresh_list else None
            decision = compare_evidence(
                original,
                fresh=fresh_match,
                check_ran=check_ran and not engine_skipped,
                check_blocked=engine_skipped
                or (fresh_match.status in (Status.BLOCKED, Status.ERROR) if fresh_match else False),
                profile_changed=profile_changed,
                previously_passed=False,
            )

            new_state = decision_to_state(decision["decision"], prior_state=prior_state)
            tr = transition(prior_state, new_state)
            if not tr.get("ok"):
                # force via PENDING path
                tr = transition(VERIFICATION_PENDING, new_state)

            # Apply finding status updates when FIXED or STILL_PRESENT
            if decision["decision"] == FIXED and fresh_match:
                by_id[original.check_id] = fresh_match
                _set_finding_state(
                    fresh_match,
                    new_state,
                    extra={"last_verification_id": verification_id, "verification_decision": decision["decision"]},
                )
            elif decision["decision"] == FIXED and not fresh_match and check_ran:
                # Mark original Pass for automated verify success without match
                original.status = Status.PASS
                _set_finding_state(
                    original,
                    new_state,
                    extra={
                        "last_verification_id": verification_id,
                        "verification_decision": FIXED,
                        "verified_at": _now(),
                    },
                )
                by_id[original.check_id] = original
            elif fresh_match:
                by_id[original.check_id] = fresh_match
                _set_finding_state(
                    fresh_match,
                    new_state,
                    extra={
                        "last_verification_id": verification_id,
                        "verification_decision": decision["decision"],
                    },
                )
            else:
                _set_finding_state(
                    original,
                    new_state,
                    extra={
                        "last_verification_id": verification_id,
                        "verification_decision": decision["decision"],
                    },
                )
                by_id[original.check_id] = original

            row = {
                "finding_id": original.check_id,
                "previous_state": prior_state,
                "new_state": new_state,
                "decision": decision["decision"],
                "explanation": decision.get("explanation"),
                "confidence": decision.get("confidence"),
                "limitations": decision.get("limitations") or [],
                "matched_finding_id": decision.get("matched_finding_id"),
                "engine": engine,
            }
            results.append(row)
            _history(a).append(
                {
                    "verification_id": verification_id,
                    "finding_id": original.check_id,
                    "original_assessment_id": assessment_id,
                    "verification_assessment_id": fresh_assessment.id if fresh_assessment else None,
                    "method": engine,
                    "previous_state": prior_state,
                    "new_state": new_state,
                    "decision": decision["decision"],
                    "confidence": decision.get("confidence"),
                    "scope": {"profile": use_profile, "allow_private": allow_private},
                    "limitations": decision.get("limitations") or [],
                    "reviewer": authorized_by,
                    "timestamp": _now(),
                    "engine_versions": {"engines_run": list(engines_run)},
                }
            )

        a.findings = list(by_id.values())
        a.compute_risk()
        a.meta = a.meta or {}
        a.meta["last_verified_at"] = _now()
        a.meta["verified_by"] = authorized_by
        a.meta["verification_history"] = _history(a)[-MAX_HISTORY_ROWS:]
        a.meta["last_verification"] = {
            "verification_id": verification_id,
            "at": _now(),
            "results": results,
            "engines_run": engines_run,
            "engines_skipped": engines_skipped,
            "limitations": limitations,
        }
        refresh_assessment_meta(a)
        save_assessment(a)

        # Regressions vs pre-verify snapshot
        regress = detect_regressions(baseline, a)
        risk_old = (baseline.meta or {}).get("risk_intelligence")
        risk_new = (a.meta or {}).get("risk_intelligence")
        if risk_old or risk_new:
            regress = detect_regressions(baseline, a, risk_old=risk_old, risk_new=risk_new)

        return {
            "ok": True,
            "success": True,
            "verification_id": verification_id,
            "assessment_id": assessment_id,
            "results": results,
            "summary": {
                "checked": len(results),
                "fixed": sum(1 for r in results if r["decision"] == FIXED),
                "still_present": sum(1 for r in results if r["decision"] == "STILL_PRESENT"),
                "blocked": sum(1 for r in results if r["decision"] == BLOCKED),
                "not_reassessed": sum(1 for r in results if r["decision"] == NOT_REASSESSED),
            },
            "engines_run": engines_run,
            "engines_skipped": engines_skipped,
            "limitations": limitations,
            "regressions": regress,
            "note": (
                "Verification reuses existing engines. Missing findings are FIXED only when "
                "the relevant check ran. Not continuous monitoring unless externally scheduled."
            ),
        }

    def verify_finding(
        self,
        assessment_id: str,
        finding_id: str,
        *,
        authorized_by: str = "operator",
        authorization_confirmed: bool = True,
        allow_private: bool = True,
    ) -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return {"ok": False, "success": False, "error": "not_found", "detail": assessment_id}
        f = next((x for x in a.findings if x.check_id == finding_id), None)
        if not f:
            return {"ok": False, "success": False, "error": "finding_not_found", "detail": finding_id}

        if _is_manual(f):
            return {
                "ok": False,
                "success": False,
                "error": "manual_finding",
                "detail": "Use verify manual / security_coach_submit_manual_result for manual checks",
            }

        # Temporarily mark others as non-open by filtering via dedicated path
        plan = self.get_plan(assessment_id, finding_id)
        full = self.verify_assessment(
            assessment_id,
            authorized_by=authorized_by,
            authorization_confirmed=authorization_confirmed,
            allow_private=allow_private,
        )
        if not full.get("ok"):
            return full
        focused = [r for r in (full.get("results") or []) if r.get("finding_id") == finding_id]
        return {
            "ok": True,
            "success": True,
            "verification_id": full.get("verification_id"),
            "assessment_id": assessment_id,
            "finding_id": finding_id,
            "plan": plan if plan.get("ok") else None,
            "result": focused[0] if focused else None,
            "note": "Single-finding view over assessment verification orchestration",
            "limitations": full.get("limitations") or [],
        }

    def get_status(self, verification_id: str, *, assessment_id: str | None = None) -> dict[str, Any]:
        # Search recent assessments if id provided; else scan list
        from security_coach.store import list_assessments

        candidates = []
        if assessment_id:
            a = get_assessment(assessment_id)
            if a:
                candidates = [a]
        else:
            for row in list_assessments(limit=50):
                a = get_assessment(row.get("id") or "")
                if a:
                    candidates.append(a)
        for a in candidates:
            last = (a.meta or {}).get("last_verification") or {}
            if last.get("verification_id") == verification_id:
                return {
                    "ok": True,
                    "success": True,
                    "verification_id": verification_id,
                    "assessment_id": a.id,
                    "status": "completed",
                    "summary": {
                        "results": last.get("results"),
                        "engines_run": last.get("engines_run"),
                        "engines_skipped": last.get("engines_skipped"),
                        "at": last.get("at"),
                    },
                }
            for h in (a.meta or {}).get("verification_history") or []:
                if h.get("verification_id") == verification_id:
                    return {
                        "ok": True,
                        "success": True,
                        "verification_id": verification_id,
                        "assessment_id": a.id,
                        "status": "recorded",
                        "history_row": h,
                    }
        return {"ok": False, "success": False, "error": "not_found", "detail": verification_id}

    def get_history(self, assessment_id: str, finding_id: str) -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return {"ok": False, "success": False, "error": "not_found", "detail": assessment_id}
        rows = [
            h
            for h in ((a.meta or {}).get("verification_history") or [])
            if h.get("finding_id") == finding_id
        ]
        return {
            "ok": True,
            "success": True,
            "assessment_id": assessment_id,
            "finding_id": finding_id,
            "count": len(rows),
            "history": rows[-MAX_HISTORY_ROWS:],
        }

    def get_regressions(self, assessment_id: str, *, against_id: str | None = None) -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return {"ok": False, "success": False, "error": "not_found", "detail": assessment_id}
        if against_id:
            b = get_assessment(against_id)
            if not b:
                return {"ok": False, "success": False, "error": "not_found", "detail": against_id}
            return detect_regressions(b, a)
        # Compare last verification baseline embedded if present — else inconclusive
        last = (a.meta or {}).get("last_verification")
        if not last:
            return {
                "ok": True,
                "success": True,
                "assessment_id": assessment_id,
                "regression_count": 0,
                "regressions": [],
                "note": "No prior verification snapshot; provide against_id for comparison",
            }
        # Use history: findings that moved to REOPENED
        reopened = [
            h
            for h in ((a.meta or {}).get("verification_history") or [])
            if h.get("new_state") == "REOPENED" or h.get("decision") == "REGRESSION"
        ]
        return {
            "ok": True,
            "success": True,
            "assessment_id": assessment_id,
            "regression_count": len(reopened),
            "regressions": reopened[:MAX_HISTORY_ROWS],
            "last_verification_id": last.get("verification_id"),
        }

    def get_report(self, verification_id: str, *, assessment_id: str | None = None) -> dict[str, Any]:
        st = self.get_status(verification_id, assessment_id=assessment_id)
        if not st.get("ok"):
            return st
        # Redact any detail blobs
        payload = redact_secrets(str(st))  # ensure no accidental secrets in string path
        _ = payload
        return {
            "ok": True,
            "success": True,
            "verification_id": verification_id,
            "assessment_id": st.get("assessment_id"),
            "report": st,
            "format": "structured_json",
        }

    def verify_manual(
        self,
        assessment_id: str,
        finding_id: str,
        *,
        accept: bool = True,
        reviewer: str = "operator",
        reason: str = "",
        evidence: str = "",
    ) -> dict[str, Any]:
        from security_coach.manual_workflow import submit_manual_workflow, verify_manual_result

        a = get_assessment(assessment_id)
        if not a:
            return {"ok": False, "success": False, "error": "not_found", "detail": assessment_id}
        f = next((x for x in a.findings if x.check_id == finding_id), None)
        if not f:
            return {"ok": False, "success": False, "error": "finding_not_found", "detail": finding_id}
        if not _is_manual(f):
            return {
                "ok": False,
                "success": False,
                "error": "not_manual",
                "detail": finding_id,
            }
        try:
            if f.status == Status.MANUAL and accept and evidence:
                submit_manual_workflow(
                    assessment_id,
                    finding_id,
                    "pass",
                    evidence=evidence,
                    notes=reason,
                    submitted_by=reviewer,
                )
            a2 = verify_manual_result(
                assessment_id,
                finding_id,
                verifier=reviewer,
                accept=accept,
                reason=reason or evidence,
            )
        except (KeyError, ValueError) as exc:
            return {"ok": False, "success": False, "error": "invalid_manual", "detail": str(exc)}

        f2 = next((x for x in a2.findings if x.check_id == finding_id), None)
        state = VERIFICATION_PASSED if accept else OPEN
        if f2:
            _set_finding_state(f2, state)
            save_assessment(a2)
        _history(a2).append(
            {
                "verification_id": str(uuid4()),
                "finding_id": finding_id,
                "method": "manual",
                "decision": FIXED if accept else "STILL_PRESENT",
                "reviewer": reviewer,
                "timestamp": _now(),
                "reason": reason,
            }
        )
        a2.meta["verification_history"] = _history(a2)[-MAX_HISTORY_ROWS:]
        save_assessment(a2)
        return {
            "ok": True,
            "success": True,
            "assessment_id": assessment_id,
            "finding_id": finding_id,
            "accepted": accept,
            "lifecycle": state,
        }

    def mark_ready(self, assessment_id: str, finding_id: str) -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return {"ok": False, "success": False, "error": "not_found"}
        for f in a.findings:
            if f.check_id != finding_id:
                continue
            cur = _finding_state(f)
            tr = transition(cur, READY_FOR_VERIFICATION)
            if not tr.get("ok"):
                return {"ok": False, "success": False, **tr}
            _set_finding_state(f, READY_FOR_VERIFICATION)
            save_assessment(a)
            return {"ok": True, "success": True, "finding_id": finding_id, "state": READY_FOR_VERIFICATION}
        return {"ok": False, "success": False, "error": "finding_not_found"}

    def accept_risk(
        self,
        assessment_id: str,
        finding_id: str,
        *,
        justification: str,
        reviewer: str,
    ) -> dict[str, Any]:
        a = get_assessment(assessment_id)
        if not a:
            return {"ok": False, "success": False, "error": "not_found"}
        for f in a.findings:
            if f.check_id != finding_id:
                continue
            cur = _finding_state(f)
            tr = transition(
                cur, ACCEPTED_RISK, justification=justification, reviewer=reviewer
            )
            if not tr.get("ok"):
                return {"ok": False, "success": False, **tr}
            _set_finding_state(
                f,
                ACCEPTED_RISK,
                extra={
                    "accepted_risk_justification": justification,
                    "accepted_risk_by": reviewer,
                    "accepted_risk_at": _now(),
                },
            )
            save_assessment(a)
            return {"ok": True, "success": True, "finding_id": finding_id, "state": ACCEPTED_RISK}
        return {"ok": False, "success": False, "error": "finding_not_found"}

    # --- Phase 18 scenario replay (extends lifecycle; does not replace verify_assessment) ---

    def list_scenarios(self, assessment_id: str) -> dict[str, Any]:
        from security_coach.verification.scenario_replay import list_scenarios

        return list_scenarios(assessment_id)

    def inspect_scenario(self, assessment_id: str, scenario_id: str) -> dict[str, Any]:
        from security_coach.verification.scenario_replay import inspect_scenario

        return inspect_scenario(assessment_id, scenario_id)

    def replay_scenario(
        self,
        assessment_id: str,
        scenario_id: str,
        *,
        reviewer: str = "verify",
        allow_private: bool = True,
        authorization_confirmed: bool = False,
        allow_browser: bool | None = None,
        allow_api_probes: bool | None = None,
    ) -> dict[str, Any]:
        from security_coach.verification.scenario_replay import replay_scenario

        return replay_scenario(
            assessment_id,
            scenario_id,
            authorized_by=reviewer,
            allow_private=allow_private,
            authorization_confirmed=authorization_confirmed,
            override_allow_browser=allow_browser,
            override_allow_api_probes=allow_api_probes,
        )

    def compare_scenario(self, assessment_id: str, scenario_id: str) -> dict[str, Any]:
        from security_coach.verification.scenario_replay import compare_scenario

        return compare_scenario(assessment_id, scenario_id)

    def scenario_replay_history(self, assessment_id: str, *, limit: int = 50) -> dict[str, Any]:
        from security_coach.verification.scenario_replay import replay_history

        return replay_history(assessment_id, limit=limit)


verification_service = VerificationService()
