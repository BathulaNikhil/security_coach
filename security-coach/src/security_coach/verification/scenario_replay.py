"""Phase 18 — extract, classify, and replay Phase 16/17 scenarios via existing engines."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from security_coach.core.evidence import redact_secrets
from security_coach.models import Assessment, Finding, Status
from security_coach.runner import run_assessment
from security_coach.store import get_assessment, save_assessment
from security_coach.verification.scenario_compare import (
    BLOCKED,
    EXPIRED,
    MANUAL_ONLY,
    REPLAYABLE,
    REPLAYABLE_WITH_CONFIGURATION,
    UNSUPPORTED,
    compare_scenario_evidence,
    normalize_evidence_slice,
)

_INJ_PREFIXES = ("inj.",)
_BUSL_PREFIXES = ("busl.",)
_BROWSER_PREFIXES = ("browser.",)
_SCENARIO_FAMILIES = {
    "inj.sql_indicator": "sql_indicator",
    "inj.nosql_indicator": "nosql_indicator",
    "inj.path_traversal_safe": "path_traversal",
    "inj.input_discovery": "input_discovery",
    "busl.workflow_transition": "workflow",
    "busl.transaction_integrity": "transaction",
    "busl.replay_idempotency": "replay",
    "busl.multistep_ownership": "ownership",
    "browser.discovery": "browser_discovery",
    "browser.dom_xss_marker": "dom_xss",
    "browser.html_injection": "html_injection",
    "browser.storage_keys": "storage",
    "browser.postmessage": "postmessage",
    "browser.csp_effective": "csp",
    "browser.sourcemap_exposure": "sourcemap",
    "browser.open_redirect": "open_redirect",
    "browser.websocket": "websocket",
    "browser.service_worker": "service_worker",
    "browser.wasm_recon": "wasm",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _family_for(check_id: str, evidence: dict[str, Any]) -> str:
    if evidence.get("family"):
        return str(evidence["family"])
    return _SCENARIO_FAMILIES.get(check_id) or check_id.split(".", 1)[0]


def _is_scenario_finding(f: Finding) -> bool:
    cid = str(f.check_id or "")
    return cid.startswith(_INJ_PREFIXES + _BUSL_PREFIXES + _BROWSER_PREFIXES)


def extract_scenarios(assessment: Assessment) -> list[dict[str, Any]]:
    """Build replayable scenario descriptors from assessment findings (no secrets)."""
    meta = assessment.meta or {}
    auth_cfg = meta.get("auth_config") if isinstance(meta.get("auth_config"), dict) else {}
    out: list[dict[str, Any]] = []
    for f in assessment.findings:
        if not _is_scenario_finding(f):
            continue
        ev = f.evidence if isinstance(f.evidence, dict) else {}
        scenario_id = str(
            ev.get("scenario_id")
            or f"{f.check_id}:{ev.get('fingerprint') or ev.get('assessment_fingerprint') or f.check_id}"
        )
        family = _family_for(f.check_id, ev)
        row = {
            "scenario_id": scenario_id,
            "assessment_id": assessment.id,
            "check_id": f.check_id,
            "control_ids": list(f.wstg_ids or []) + [f"checklist.{i}" for i in (f.checklist_ids or [])],
            "family": family,
            "engine": (
                "browser"
                if f.check_id.startswith("browser.")
                else "business_logic"
                if f.check_id.startswith("busl.")
                else "injection"
                if f.check_id.startswith("inj.")
                else "dynamic"
            ),
            "target_url": assessment.target_url,
            "original_status": f.status.value,
            "fingerprint": ev.get("fingerprint") or ev.get("assessment_fingerprint"),
            "policy_fingerprint": ev.get("policy_fingerprint"),
            "evidence_slice": normalize_evidence_slice(ev),
            "allow_browser": bool(auth_cfg.get("allow_browser") or meta.get("allow_browser")),
            "allow_api_probes": bool(auth_cfg.get("allow_api_probes") or meta.get("api_probes_enabled")),
            "allow_api_write_tests": bool(auth_cfg.get("allow_api_write_tests")),
            "allow_authenticated": bool(meta.get("allow_authenticated")),
            "openapi_path": auth_cfg.get("openapi_path") or meta.get("openapi_path"),
            "api_base": auth_cfg.get("api_base") or meta.get("api_base"),
            "prefer_playwright": bool(auth_cfg.get("prefer_playwright")),
            "recorded_at": (meta.get("completed_at") or meta.get("started_at")),
        }
        row["eligibility"] = classify_eligibility(row, auth_cfg=auth_cfg, assessment_meta=meta)
        out.append(row)
    return out


def classify_eligibility(
    scenario: dict[str, Any],
    *,
    auth_cfg: dict[str, Any] | None = None,
    assessment_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify whether a scenario can be replayed safely."""
    cfg = auth_cfg or {}
    meta = assessment_meta or {}
    engine = scenario.get("engine")
    check_id = str(scenario.get("check_id") or "")

    if meta.get("authorization_expired") or cfg.get("authorization_expired"):
        return {"status": EXPIRED, "reason": "authorization_expired"}

    if engine == "browser":
        if not (scenario.get("allow_browser") or cfg.get("allow_browser") or meta.get("allow_browser")):
            return {
                "status": REPLAYABLE_WITH_CONFIGURATION,
                "reason": "requires_allow_browser",
            }
        return {"status": REPLAYABLE, "reason": "browser_passive_replay"}

    if engine == "business_logic":
        if not (scenario.get("allow_api_probes") or cfg.get("allow_api_probes")):
            return {"status": REPLAYABLE_WITH_CONFIGURATION, "reason": "requires_allow_api_probes"}
        if not (
            scenario.get("allow_api_write_tests")
            or cfg.get("allow_api_write_tests")
            or cfg.get("test_environment")
            or cfg.get("isolated_test_environment")
        ):
            return {
                "status": BLOCKED,
                "reason": "missing_write_authorization_or_test_environment",
            }
        if not (cfg.get("business_logic") or cfg.get("busl_policy")):
            # Policy may still be in assessment meta auth_config; if absent → blocked
            if not (meta.get("auth_config") or {}).get("business_logic"):
                return {"status": BLOCKED, "reason": "missing_business_logic_policy"}
        return {"status": REPLAYABLE, "reason": "busl_gated_replay"}

    if engine == "injection":
        if check_id.startswith("inj.") and not (
            scenario.get("allow_api_probes") or cfg.get("allow_api_probes") or cfg.get("api_base")
        ):
            return {"status": REPLAYABLE_WITH_CONFIGURATION, "reason": "requires_allow_api_probes"}
        return {"status": REPLAYABLE, "reason": "injection_indicator_replay"}

    return {"status": MANUAL_ONLY, "reason": "unsupported_engine_for_auto_replay"}


def list_scenarios(assessment_id: str) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found", "detail": assessment_id}
    scenarios = extract_scenarios(a)
    return {
        "ok": True,
        "assessment_id": assessment_id,
        "count": len(scenarios),
        "scenarios": scenarios,
        "limitation": "Scenarios derived from finding evidence; raw secrets never included",
    }


def inspect_scenario(assessment_id: str, scenario_id: str) -> dict[str, Any]:
    listed = list_scenarios(assessment_id)
    if not listed.get("ok"):
        return listed
    for s in listed.get("scenarios") or []:
        if s.get("scenario_id") == scenario_id or s.get("check_id") == scenario_id:
            return {"ok": True, "scenario": s}
    return {"ok": False, "error": "scenario_not_found", "detail": scenario_id}


def _auth_config_from_assessment(a: Assessment) -> dict[str, Any]:
    meta = a.meta or {}
    cfg = dict(meta.get("auth_config") or {}) if isinstance(meta.get("auth_config"), dict) else {}
    # Restore common gates from meta if not nested
    for key in (
        "allow_browser",
        "allow_api_write_tests",
        "prefer_playwright",
        "openapi_path",
        "api_base",
        "business_logic",
        "sql_probe",
        "path_traversal_fixture",
        "authorized_test_accounts",
        "test_environment",
        "isolated_test_environment",
    ):
        if key not in cfg and meta.get(key) is not None:
            cfg[key] = meta[key]
    return cfg


def replay_scenario(
    assessment_id: str,
    scenario_id: str,
    *,
    authorized_by: str = "verify",
    allow_private: bool = True,
    authorization_confirmed: bool = False,
    override_allow_browser: bool | None = None,
    override_allow_api_probes: bool | None = None,
) -> dict[str, Any]:
    """Re-run a single scenario check via run_assessment; compare evidence."""
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found", "detail": assessment_id}

    inspected = inspect_scenario(assessment_id, scenario_id)
    if not inspected.get("ok"):
        return inspected
    scenario = inspected["scenario"]
    auth_cfg = _auth_config_from_assessment(a)
    if override_allow_browser is not None:
        auth_cfg["allow_browser"] = override_allow_browser
        scenario = {**scenario, "allow_browser": override_allow_browser}
    if override_allow_api_probes is not None:
        auth_cfg["allow_api_probes"] = override_allow_api_probes
        scenario = {**scenario, "allow_api_probes": override_allow_api_probes}

    eligibility = classify_eligibility(scenario, auth_cfg=auth_cfg, assessment_meta=a.meta or {})
    elig_status = eligibility.get("status")

    replay_id = str(uuid4())
    record: dict[str, Any] = {
        "replay_id": replay_id,
        "scenario_id": scenario.get("scenario_id"),
        "check_id": scenario.get("check_id"),
        "assessment_id": assessment_id,
        "eligibility": eligibility,
        "started_at": _now(),
        "authorized_by": authorized_by,
        "authorization_confirmed": bool(authorization_confirmed),
    }

    if not authorization_confirmed:
        record.update(
            {
                "ok": False,
                "error": "authorization_not_confirmed",
                "comparison": compare_scenario_evidence(
                    original_status=str(scenario.get("original_status")),
                    original_evidence=scenario.get("evidence_slice"),
                    replay_status=None,
                    replay_evidence=None,
                    check_ran=False,
                    eligibility=BLOCKED,
                ),
            }
        )
        _append_replay_history(a, record)
        return record

    if elig_status in {BLOCKED, EXPIRED, UNSUPPORTED, MANUAL_ONLY}:
        record.update(
            {
                "ok": False,
                "error": "not_eligible",
                "comparison": compare_scenario_evidence(
                    original_status=str(scenario.get("original_status")),
                    original_evidence=scenario.get("evidence_slice"),
                    replay_status=None,
                    replay_evidence=None,
                    check_ran=False,
                    eligibility=str(elig_status),
                ),
            }
        )
        _append_replay_history(a, record)
        return record

    if elig_status == REPLAYABLE_WITH_CONFIGURATION:
        # Still attempt if overrides satisfied gates; else stop
        if scenario.get("engine") == "browser" and not auth_cfg.get("allow_browser"):
            record.update(
                {
                    "ok": False,
                    "error": "requires_allow_browser",
                    "comparison": compare_scenario_evidence(
                        original_status=str(scenario.get("original_status")),
                        original_evidence=scenario.get("evidence_slice"),
                        replay_status=None,
                        replay_evidence=None,
                        check_ran=False,
                        eligibility=REPLAYABLE_WITH_CONFIGURATION,
                    ),
                }
            )
            _append_replay_history(a, record)
            return record

    check_id = str(scenario.get("check_id"))
    try:
        fresh = run_assessment(
            a.target_url,
            authorized_by=authorized_by,
            allow_private=allow_private,
            mode="auto",
            profile="comprehensive",
            check_ids=[check_id],
            allow_authenticated=bool((a.meta or {}).get("allow_authenticated")),
            auth_config=auth_cfg,
            roles=(a.meta or {}).get("roles") if isinstance((a.meta or {}).get("roles"), dict) else {},
            credentials={},  # never replay raw credentials from storage
            api_base=auth_cfg.get("api_base") or (a.meta or {}).get("api_base"),
            allow_api_probes=bool(auth_cfg.get("allow_api_probes") or auth_cfg.get("api_base")),
            openapi_path=auth_cfg.get("openapi_path"),
            allow_api_write_tests=bool(auth_cfg.get("allow_api_write_tests")),
            allow_browser=bool(auth_cfg.get("allow_browser")),
            prefer_playwright=bool(auth_cfg.get("prefer_playwright")),
        )
    except Exception as exc:  # noqa: BLE001
        record.update(
            {
                "ok": False,
                "error": "replay_exception",
                "detail": redact_secrets(str(exc))[:300],
                "comparison": compare_scenario_evidence(
                    original_status=str(scenario.get("original_status")),
                    original_evidence=scenario.get("evidence_slice"),
                    replay_status=Status.ERROR.value,
                    replay_evidence={"error": "replay_exception"},
                    check_ran=False,
                    eligibility=str(elig_status),
                ),
            }
        )
        _append_replay_history(a, record)
        return record

    fresh_f = next((x for x in fresh.findings if x.check_id == check_id), None)
    identity_mismatch = bool((a.meta or {}).get("allow_authenticated")) and not (
        auth_cfg.get("roles") or (a.meta or {}).get("roles")
    )
    # Authenticated scenarios without stored roles/credentials → not comparable for authz
    if check_id.startswith("busl.") and identity_mismatch:
        capability = True
    else:
        capability = False

    comparison = compare_scenario_evidence(
        original_status=str(scenario.get("original_status")),
        original_evidence=scenario.get("evidence_slice"),
        replay_status=fresh_f.status.value if fresh_f else None,
        replay_evidence=fresh_f.evidence if fresh_f else None,
        check_ran=fresh_f is not None,
        eligibility=REPLAYABLE,
        identity_mismatch=False,
        capability_mismatch=capability
        and bool(fresh_f and fresh_f.status == Status.BLOCKED),
    )

    record.update(
        {
            "ok": True,
            "completed_at": _now(),
            "replay_status": fresh_f.status.value if fresh_f else None,
            "replay_evidence_slice": normalize_evidence_slice(
                fresh_f.evidence if fresh_f else None
            ),
            "comparison": comparison,
            "fresh_assessment_id": getattr(fresh, "id", None),
        }
    )
    _append_replay_history(a, record)
    return record


def compare_scenario(assessment_id: str, scenario_id: str) -> dict[str, Any]:
    """Return latest replay comparison for a scenario, if any."""
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found", "detail": assessment_id}
    hist = ((a.meta or {}).get("scenario_replay_history") or [])
    matches = [
        h
        for h in hist
        if isinstance(h, dict)
        and (h.get("scenario_id") == scenario_id or h.get("check_id") == scenario_id)
    ]
    if not matches:
        inspected = inspect_scenario(assessment_id, scenario_id)
        if not inspected.get("ok"):
            return inspected
        return {
            "ok": True,
            "scenario": inspected["scenario"],
            "latest_replay": None,
            "limitation": "No replay history yet — run verify replay first",
        }
    latest = matches[-1]
    return {
        "ok": True,
        "scenario_id": scenario_id,
        "latest_replay": latest,
        "comparison": latest.get("comparison"),
        "replay_count": len(matches),
    }


def _append_replay_history(assessment: Assessment, record: dict[str, Any]) -> None:
    meta = dict(assessment.meta or {})
    hist = list(meta.get("scenario_replay_history") or [])
    # Cap history
    hist.append({k: v for k, v in record.items() if k != "raw"})
    meta["scenario_replay_history"] = hist[-100:]
    assessment.meta = meta
    save_assessment(assessment)


def replay_history(assessment_id: str, *, limit: int = 50) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found", "detail": assessment_id}
    hist = list(((a.meta or {}).get("scenario_replay_history") or []))
    return {
        "ok": True,
        "assessment_id": assessment_id,
        "count": len(hist),
        "history": hist[-max(1, limit) :],
    }
