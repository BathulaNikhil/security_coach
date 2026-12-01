#!/usr/bin/env python3
"""Operator-controlled live-lab validation harness (Phase 25).

Does NOT run assessments unless the operator explicitly authorizes a lab target.

Required environment:
  SECURITY_COACH_LAB_AUTHORIZED=1
  SECURITY_COACH_LAB_URL=https://lab.example/  (or http://127.0.0.1:...)
Optional:
  SECURITY_COACH_LAB_BY=operator_name
  SECURITY_COACH_LAB_OPENAPI=path/to/openapi.json
  SECURITY_COACH_LAB_AUTH=1              # enable allow_authenticated (still needs credentials via env JSON)
  SECURITY_COACH_LAB_CREDENTIALS_JSON={"username":"...","password":"..."}
  SECURITY_COACH_LAB_PLAYWRIGHT=1        # prefer Playwright when [browser] extra installed
  SECURITY_COACH_LAB_REPO=path/to/local/repo

Without authorization this script exits 2 and prints gate requirements.
It never fabricates live validation results.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def _gate() -> dict:
    authorized = os.environ.get("SECURITY_COACH_LAB_AUTHORIZED", "").strip().lower() in {"1", "true", "yes"}
    url = (os.environ.get("SECURITY_COACH_LAB_URL") or "").strip()
    creds_raw = (os.environ.get("SECURITY_COACH_LAB_CREDENTIALS_JSON") or "").strip()
    credentials = None
    if creds_raw:
        try:
            credentials = json.loads(creds_raw)
        except json.JSONDecodeError:
            credentials = {"_error": "invalid_json"}
    return {
        "authorized": authorized,
        "url": url,
        "by": os.environ.get("SECURITY_COACH_LAB_BY")
        or os.environ.get("USER")
        or os.environ.get("USERNAME")
        or "lab-operator",
        "openapi": (os.environ.get("SECURITY_COACH_LAB_OPENAPI") or "").strip() or None,
        "allow_authenticated": os.environ.get("SECURITY_COACH_LAB_AUTH", "").strip().lower()
        in {"1", "true", "yes"},
        "credentials": credentials,
        "playwright": os.environ.get("SECURITY_COACH_LAB_PLAYWRIGHT", "").strip().lower()
        in {"1", "true", "yes"},
        "repo": (os.environ.get("SECURITY_COACH_LAB_REPO") or "").strip() or None,
    }


def _assessment_id(result: object) -> str | None:
    if isinstance(result, dict):
        return (result.get("assessment") or {}).get("id") or result.get("assessment_id")
    return getattr(result, "id", None)


def _finding_count(result: object) -> int | None:
    if isinstance(result, dict):
        a = result.get("assessment") or result
        findings = a.get("findings") if isinstance(a, dict) else None
        return len(findings) if isinstance(findings, list) else result.get("finding_count")
    findings = getattr(result, "findings", None)
    return len(findings) if findings is not None else None


def main(argv: list[str] | None = None) -> int:
    _ = argv
    cfg = _gate()
    report: dict = {
        "harness": "live_lab_harness",
        "version": "0.8.1",
        "at": datetime.now(timezone.utc).isoformat(),
        "gate": {
            "authorized": cfg["authorized"],
            "url_supplied": bool(cfg["url"]),
            "workflows": ["url", "authenticated", "openapi", "playwright", "repo_static"],
        },
        "runs": [],
        "note": "No fabricated live validation. Operator must supply lab target + authorization.",
    }

    if not cfg["authorized"] or not cfg["url"]:
        report["status"] = "REFUSED"
        report["reason"] = (
            "Set SECURITY_COACH_LAB_AUTHORIZED=1 and SECURITY_COACH_LAB_URL=<authorized lab> "
            "before running. This harness will not probe unauthorized or unspecified targets."
        )
        print(json.dumps(report, indent=2))
        return 2

    from security_coach.services.assessment import AssessmentService

    svc = AssessmentService()
    by = cfg["by"]

    # URL workflow — LAB_AUTHORIZED implies operator attestation for this harness only
    try:
        result = svc.assess_url(
            cfg["url"],
            authorized_by=by,
            mode="auto",
            profile="standard",
            authorization_confirmed=True,
            allow_browser=cfg["playwright"],
            prefer_playwright=cfg["playwright"],
            openapi_path=cfg["openapi"],
        )
        if isinstance(result, dict) and result.get("ok") is False:
            report["runs"].append(
                {
                    "workflow": "url",
                    "status": "ERROR",
                    "error": result.get("error") or result.get("detail") or result,
                }
            )
        else:
            report["runs"].append(
                {
                    "workflow": "url",
                    "status": "RAN",
                    "assessment_id": _assessment_id(result),
                    "finding_count": _finding_count(result),
                }
            )
    except Exception as exc:  # noqa: BLE001
        report["runs"].append({"workflow": "url", "status": "ERROR", "error": str(exc)[:300]})

    # Authenticated workflow
    if cfg["allow_authenticated"]:
        if cfg["credentials"] and "_error" in (cfg["credentials"] or {}):
            report["runs"].append(
                {"workflow": "authenticated", "status": "SKIP", "reason": "invalid SECURITY_COACH_LAB_CREDENTIALS_JSON"}
            )
        else:
            try:
                result = svc.assess_url(
                    cfg["url"],
                    authorized_by=by,
                    mode="auto",
                    profile="standard",
                    authorization_confirmed=True,
                    allow_authenticated=True,
                    credentials=cfg["credentials"],
                )
                report["runs"].append(
                    {
                        "workflow": "authenticated",
                        "status": "RAN" if not (isinstance(result, dict) and result.get("ok") is False) else "ERROR",
                        "assessment_id": _assessment_id(result),
                        "finding_count": _finding_count(result),
                        "note": "allow_authenticated=True; attestation/scope still enforced",
                        "error": result.get("error") if isinstance(result, dict) and result.get("ok") is False else None,
                    }
                )
            except Exception as exc:  # noqa: BLE001
                report["runs"].append(
                    {"workflow": "authenticated", "status": "ERROR", "error": str(exc)[:300]}
                )
    else:
        report["runs"].append(
            {"workflow": "authenticated", "status": "SKIP", "reason": "SECURITY_COACH_LAB_AUTH unset"}
        )

    # OpenAPI inventory (parse-only unless URL assessment separately enabled)
    if cfg["openapi"]:
        try:
            from security_coach.openapi import build_operation_inventory, load_openapi_document

            doc = load_openapi_document(cfg["openapi"])
            inv = build_operation_inventory(doc)
            report["runs"].append(
                {
                    "workflow": "openapi",
                    "status": "RAN",
                    "operation_count": inv.get("operation_count"),
                    "openapi_version": inv.get("openapi_version"),
                    "note": "Inventory only — does not imply live API probing without assess_url flags",
                }
            )
        except Exception as exc:  # noqa: BLE001
            report["runs"].append({"workflow": "openapi", "status": "ERROR", "error": str(exc)[:300]})
    else:
        report["runs"].append(
            {"workflow": "openapi", "status": "SKIP", "reason": "SECURITY_COACH_LAB_OPENAPI unset"}
        )

    # Playwright / browser passive
    if cfg["playwright"]:
        try:
            from security_coach.browser import run_browser_passive_assessment

            assessment = run_browser_passive_assessment(
                cfg["url"], prefer_playwright=True
            )
            report["runs"].append(
                {
                    "workflow": "playwright",
                    "status": "RAN",
                    "backend": getattr(assessment, "backend", None),
                    "ok": getattr(assessment, "ok", None),
                }
            )
        except ImportError:
            report["runs"].append(
                {
                    "workflow": "playwright",
                    "status": "SKIP",
                    "reason": "browser extra not installed ([browser])",
                }
            )
        except Exception as exc:  # noqa: BLE001
            report["runs"].append({"workflow": "playwright", "status": "ERROR", "error": str(exc)[:300]})
    else:
        report["runs"].append(
            {"workflow": "playwright", "status": "SKIP", "reason": "SECURITY_COACH_LAB_PLAYWRIGHT unset"}
        )

    # Optional static repo
    if cfg["repo"]:
        try:
            result = svc.assess_repo(cfg["repo"], authorized_by=by, mode="auto", profile="standard")
            report["runs"].append(
                {
                    "workflow": "repo_static",
                    "status": "RAN" if not (isinstance(result, dict) and result.get("ok") is False) else "ERROR",
                    "assessment_id": _assessment_id(result),
                    "finding_count": _finding_count(result),
                    "result_ok": result.get("ok") if isinstance(result, dict) else True,
                }
            )
        except Exception as exc:  # noqa: BLE001
            report["runs"].append({"workflow": "repo_static", "status": "ERROR", "error": str(exc)[:300]})
    else:
        report["runs"].append(
            {"workflow": "repo_static", "status": "SKIP", "reason": "SECURITY_COACH_LAB_REPO unset"}
        )

    ran = sum(1 for r in report["runs"] if r.get("status") == "RAN")
    report["status"] = "COMPLETE" if ran else "COMPLETE_NO_RUNS"
    print(json.dumps(report, indent=2))
    return 0 if ran else 1


if __name__ == "__main__":
    raise SystemExit(main())
