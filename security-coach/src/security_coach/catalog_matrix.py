"""Full 70 + 136 coverage matrix with automated vs guided-manual workflows."""

from __future__ import annotations

from typing import Any

from .catalog import checklist_items, load_check_map, wstg_cases
from .checks.base import all_checks
from .models import ExecutionMode, Finding, Severity, Status


# Category → safe guided manual procedure template (defensive, no exploit payloads).
_WSTG_MANUAL_TEMPLATES: dict[str, dict[str, str]] = {
    "INFO": {
        "method": "Passive recon and documentation review",
        "prerequisites": "Authorized scope; public pages only unless auth provided",
        "steps": "Enumerate publicly reachable metadata (titles, comments, headers, linked assets). Record URLs and screenshots. Do not brute-force.",
        "evidence": "Notes of discovered endpoints, headers, and public files",
        "remediation": "Remove sensitive public metadata; ensure robots/sitemaps do not disclose private areas",
        "verify": "Re-review public surface after hardening",
    },
    "CONF": {
        "method": "Configuration review of platform and edge",
        "prerequisites": "Authorized target; optional config/read access",
        "steps": "Review TLS, methods, default pages, admin interfaces, backup files, and security headers against secure baselines.",
        "evidence": "Config excerpts / header dumps / path probe results",
        "remediation": "Harden defaults; remove unused services; enforce secure headers and TLS",
        "verify": "Re-check headers/paths and platform settings",
    },
    "IDNT": {
        "method": "Identity lifecycle review",
        "prerequisites": "Test accounts or identity admin cooperation",
        "steps": "Review registration, provisioning, role assignment, and account enumeration risks with authorized accounts only.",
        "evidence": "Account flow notes; enumeration responses (no credential stuffing)",
        "remediation": "Normalize identity responses; enforce unique identity proofs and approvals",
        "verify": "Retest registration/role flows with test users",
    },
    "ATHN": {
        "method": "Authentication control review",
        "prerequisites": "Explicit auth testing permission + test credentials",
        "steps": "Validate password policy, MFA, lockout, reset flows, and session fixation resistance using provided test accounts. No credential attacks against real users.",
        "evidence": "Auth flow results with test accounts",
        "remediation": "Enforce MFA, strong passwords, secure reset, and lockout/alerting",
        "verify": "Retest with the same authorized accounts",
    },
    "ATHZ": {
        "method": "Authorization / access-control review",
        "prerequisites": "At least two roles of test accounts",
        "steps": "Attempt horizontal/vertical access with Role A tokens against Role B objects. Record allow/deny. No privilege-escalation exploit chains beyond authorized IDOR-style checks.",
        "evidence": "Request/response pairs showing allow/deny per role",
        "remediation": "Enforce server-side authz on every object/action",
        "verify": "Repeat cross-role object access tests",
    },
    "SESS": {
        "method": "Session management review",
        "prerequisites": "Authenticated test session",
        "steps": "Inspect cookie flags, rotation on login/logout, timeout, and concurrent session policy.",
        "evidence": "Set-Cookie attributes and session lifecycle notes",
        "remediation": "Secure/HttpOnly/SameSite; regenerate session IDs; idle/absolute timeouts",
        "verify": "Confirm cookie flags and rotation after login/logout",
    },
    "INJT": {
        "method": "Input handling review (safe)",
        "prerequisites": "Authorized target; preferably non-prod",
        "steps": "Identify input sinks. Use benign probes and code/config review. Do not run destructive payloads or automated exploit kits.",
        "evidence": "Input map + safe probe outcomes / code notes",
        "remediation": "Parameterized queries, output encoding, allowlists, schema validation",
        "verify": "Retest previously risky inputs with safe validators in place",
    },
    "ERRH": {
        "method": "Error handling review",
        "prerequisites": "Authorized target",
        "steps": "Trigger expected 4xx/5xx via invalid routes/inputs; ensure no stack traces or secrets.",
        "evidence": "Error response samples",
        "remediation": "Generic client errors; detailed logs only server-side",
        "verify": "Re-trigger errors and confirm sanitized responses",
    },
    "CRYP": {
        "method": "Cryptography / TLS review",
        "prerequisites": "HTTPS endpoint",
        "steps": "Review certificate validity, protocol versions, and sensitive data protection at rest/in transit.",
        "evidence": "TLS scan notes / cert details",
        "remediation": "Modern TLS only; managed secrets; no custom crypto",
        "verify": "Re-check certificate and TLS configuration",
    },
    "BUSL": {
        "method": "Business logic review",
        "prerequisites": "Domain expert + test accounts",
        "steps": "Map critical workflows (checkout, invites, approvals). Test step skipping and replay with authorized accounts only.",
        "evidence": "Workflow diagrams and test outcomes",
        "remediation": "Server-side workflow enforcement and idempotency",
        "verify": "Retest critical workflows after fixes",
    },
    "CLNT": {
        "method": "Client-side security review",
        "prerequisites": "Browser access to target",
        "steps": "Review CSP, DOM sinks, postMessage, local storage secrets, and clickjacking defenses.",
        "evidence": "CSP reports / browser notes",
        "remediation": "Strict CSP, safe messaging origins, no secrets in storage",
        "verify": "Browser re-check of CSP and client storage",
    },
    "APIT": {
        "method": "API security review",
        "prerequisites": "API docs or discovered endpoints + auth as needed",
        "steps": "Review authn/authz, mass assignment, rate limits, and schema validation on known endpoints.",
        "evidence": "API request/response samples",
        "remediation": "Authz per resource; schema validation; rate limits",
        "verify": "Retest previously weak endpoints",
    },
    "WASM": {
        "method": "WebAssembly security review",
        "prerequisites": "App uses WASM",
        "steps": "Identify WASM modules; review trust boundaries and sensitive logic placement.",
        "evidence": "Module inventory and notes",
        "remediation": "Keep sensitive authz/crypto server-side",
        "verify": "Confirm sensitive logic not solely client-side",
    },
}


def _check_map() -> dict[str, Any]:
    raw = load_check_map()
    if not isinstance(raw, dict) or raw.get("_error"):
        return {}
    return raw.get("checks") or {}


def _auto_coverage_maps() -> tuple[dict[int, list[str]], dict[str, list[str]]]:
    """checklist_id / wstg_id -> automated check_ids that claim coverage."""
    by_c: dict[int, list[str]] = {}
    by_w: dict[str, list[str]] = {}
    cmap = _check_map()
    for check in all_checks():
        cid = getattr(getattr(check, "spec", None), "check_id", None) or getattr(check, "check_id", None)
        if not cid:
            continue
        meta = cmap.get(cid) or {}
        spec = getattr(check, "spec", None)
        c_ids = list(meta.get("checklist_ids") or [])
        w_ids = list(meta.get("wstg_ids") or [])
        if spec is not None:
            c_ids = list(dict.fromkeys(c_ids + list(spec.checklist_ids or [])))
            w_ids = list(dict.fromkeys(w_ids + list(spec.wstg_ids or [])))
        for i in c_ids:
            by_c.setdefault(int(i), []).append(cid)
        for w in w_ids:
            by_w.setdefault(str(w).upper(), []).append(cid)
    return by_c, by_w


def procedure_for_checklist(item: dict[str, Any]) -> dict[str, Any]:
    theme = str(item.get("theme") or "general")
    title = str(item.get("title") or item.get("name") or f"Checklist #{item.get('id')}")
    return {
        "id": f"checklist.{item.get('id')}",
        "catalog": "checklist-70",
        "catalog_id": item.get("id"),
        "title": title,
        "execution_mode": ExecutionMode.MANUAL.value,
        "method": "Guided defensive review mapped to checklist theme",
        "prerequisites": [
            "Authorized assessment scope",
            "Access to relevant app/config as needed for this control",
        ],
        "steps": (
            f"Evaluate control '{title}' (theme: {theme}). "
            "Confirm the secure configuration/code path exists, collect evidence "
            "(screenshots, config snippets, headers), and record gaps. "
            "Do not run exploit payloads."
        ),
        "expected_evidence": ["config or code evidence", "request/response samples if applicable"],
        "remediation": f"Implement and enforce '{title}' per secure baseline for {theme}.",
        "verification": f"Re-check '{title}' after remediation and attach updated evidence.",
        "severity_default": Severity.MEDIUM.value,
    }


def procedure_for_wstg(case: dict[str, Any]) -> dict[str, Any]:
    cat = str(case.get("category") or "INFO").upper()
    tmpl = _WSTG_MANUAL_TEMPLATES.get(cat) or _WSTG_MANUAL_TEMPLATES["INFO"]
    title = str(case.get("name") or case.get("title") or case.get("id"))
    return {
        "id": f"wstg.{case.get('id')}",
        "catalog": "wstg-136",
        "catalog_id": case.get("id"),
        "title": title,
        "category": cat,
        "execution_mode": ExecutionMode.MANUAL.value,
        "method": tmpl["method"],
        "prerequisites": [tmpl["prerequisites"], "Authorized target only"],
        "steps": f"{tmpl['steps']} Focus area: {title} ({case.get('id')}).",
        "expected_evidence": [tmpl["evidence"]],
        "remediation": tmpl["remediation"],
        "verification": tmpl["verify"],
        "severity_default": Severity.MEDIUM.value,
    }


def build_implementation_matrix() -> dict[str, Any]:
    """Every catalog entry → automated check ids and/or manual procedure."""
    by_c, by_w = _auto_coverage_maps()
    checklist_rows: list[dict[str, Any]] = []
    for item in checklist_items():
        cid = int(item["id"])
        autos = sorted(set(by_c.get(cid) or []))
        proc = procedure_for_checklist(item)
        checklist_rows.append(
            {
                "catalog_id": cid,
                "title": item.get("title"),
                "week": item.get("week"),
                "theme": item.get("theme"),
                "automated_checks": autos,
                "has_automation": bool(autos),
                "manual_procedure_id": proc["id"],
                "workflow": "automated+manual" if autos else "manual",
                "procedure": proc,
            }
        )
    wstg_rows: list[dict[str, Any]] = []
    for case in wstg_cases():
        wid = str(case.get("id"))
        autos = sorted(set(by_w.get(wid.upper()) or []))
        proc = procedure_for_wstg(case)
        wstg_rows.append(
            {
                "catalog_id": wid,
                "title": case.get("name") or case.get("title"),
                "category": case.get("category"),
                "automated_checks": autos,
                "has_automation": bool(autos),
                "manual_procedure_id": proc["id"],
                "workflow": "automated+manual" if autos else "manual",
                "procedure": proc,
            }
        )
    return {
        "checklist_70": {
            "total": len(checklist_rows),
            "with_automation": sum(1 for r in checklist_rows if r["has_automation"]),
            "manual_only": sum(1 for r in checklist_rows if not r["has_automation"]),
            "items": checklist_rows,
        },
        "wstg_136": {
            "total": len(wstg_rows),
            "with_automation": sum(1 for r in wstg_rows if r["has_automation"]),
            "manual_only": sum(1 for r in wstg_rows if not r["has_automation"]),
            "items": wstg_rows,
        },
        "note": (
            "has_automation means at least one safe automated probe maps to the entry. "
            "Every entry also has an explicit guided manual procedure. "
            "Automation alone never implies the whole WSTG case is fully tested."
        ),
    }


def build_assessment_coverage(findings: list[Finding]) -> dict[str, Any]:
    """Per-assessment status across all 206 catalog entries."""
    matrix = build_implementation_matrix()
    # Collect statuses from findings for mapped checks
    status_by_check: dict[str, Status] = {}
    for f in findings:
        status_by_check[f.check_id] = f.status
        # manual catalog findings
        if f.check_id.startswith("manual.checklist."):
            try:
                cid = int(f.check_id.rsplit(".", 1)[-1])
                status_by_check[f"checklist:{cid}"] = f.status
            except ValueError:
                pass
        if f.check_id.startswith("manual.wstg."):
            wid = f.check_id[len("manual.wstg.") :]
            status_by_check[f"wstg:{wid.upper()}"] = f.status

    def _mapping_confidence(auto_ids: list[str]) -> str:
        """Best (strongest) confidence among mapped probes."""
        raw = load_check_map()
        checks = raw.get("checks") if isinstance(raw, dict) else {}
        if not isinstance(checks, dict):
            return "PARTIAL"
        rank = {"DIRECT": 0, "PARTIAL": 1, "INDIRECT": 2, "UNSUPPORTED": 3}
        best = "PARTIAL"
        best_r = 99
        for cid in auto_ids:
            meta = checks.get(cid) or {}
            conf = str(meta.get("confidence") or "PARTIAL").upper()
            r = rank.get(conf, 9)
            if r < best_r:
                best_r = r
                best = conf
        return best

    def _rollup(auto_ids: list[str], manual_key: str) -> dict[str, Any]:
        autos = [status_by_check[i] for i in auto_ids if i in status_by_check]
        conf = _mapping_confidence(auto_ids) if auto_ids else "UNSUPPORTED"
        if manual_key in status_by_check:
            return {
                "status": status_by_check[manual_key].value,
                "source": "manual_result",
                "automated_checks": auto_ids,
                "mapping_confidence": conf,
            }
        if any(s == Status.FAIL for s in autos):
            return {
                "status": Status.FAIL.value,
                "source": "automated",
                "automated_checks": auto_ids,
                "mapping_confidence": conf,
            }
        if any(s == Status.ERROR for s in autos):
            return {
                "status": Status.ERROR.value,
                "source": "automated",
                "automated_checks": auto_ids,
                "mapping_confidence": conf,
            }
        if autos and all(s in (Status.PASS, Status.NA) for s in autos) and any(
            s == Status.PASS for s in autos
        ):
            # Only DIRECT mappings may close a catalog row as Pass without Manual confirmation.
            if conf == "DIRECT":
                return {
                    "status": Status.PASS.value,
                    "source": "automated",
                    "automated_checks": auto_ids,
                    "mapping_confidence": conf,
                }
            return {
                "status": Status.MANUAL.value,
                "source": "partial_automation_needs_confirmation",
                "automated_checks": auto_ids,
                "mapping_confidence": conf,
                "note": (
                    f"Probe signal is {conf}; confirm with Manual evidence before Pass "
                    "(does not alone prove the full catalog control)."
                ),
            }
        if autos and all(s == Status.NA for s in autos):
            return {
                "status": Status.NA.value,
                "source": "automated",
                "automated_checks": auto_ids,
                "mapping_confidence": conf,
            }
        if auto_ids:
            return {
                "status": Status.MANUAL.value,
                "source": "awaiting_manual",
                "automated_checks": auto_ids,
                "mapping_confidence": conf,
            }
        return {
            "status": Status.MANUAL.value,
            "source": "manual_procedure",
            "automated_checks": [],
            "mapping_confidence": "UNSUPPORTED",
        }

    c_rows = []
    for row in matrix["checklist_70"]["items"]:
        rolled = _rollup(row["automated_checks"], f"checklist:{row['catalog_id']}")
        c_rows.append({**{k: row[k] for k in ("catalog_id", "title", "workflow")}, **rolled})

    w_rows = []
    for row in matrix["wstg_136"]["items"]:
        rolled = _rollup(row["automated_checks"], f"wstg:{str(row['catalog_id']).upper()}")
        w_rows.append({**{k: row[k] for k in ("catalog_id", "title", "category", "workflow")}, **rolled})

    def _summ(rows: list[dict[str, Any]]) -> dict[str, int]:
        out = {"Pass": 0, "Fail": 0, "N/A": 0, "Manual": 0, "Blocked": 0, "Error": 0, "total": len(rows)}
        for r in rows:
            out[r["status"]] = out.get(r["status"], 0) + 1
        return out

    auto_findings = [f for f in findings if f.execution_mode != ExecutionMode.MANUAL.value]
    manual_findings = [f for f in findings if f.execution_mode == ExecutionMode.MANUAL.value]
    return {
        "checklist_70": {"summary": _summ(c_rows), "items": c_rows},
        "wstg_136": {"summary": _summ(w_rows), "items": w_rows},
        "automated_findings": len(auto_findings),
        "manual_findings": len(manual_findings),
        "implementation_matrix_totals": {
            "checklist_with_automation": matrix["checklist_70"]["with_automation"],
            "checklist_manual_only": matrix["checklist_70"]["manual_only"],
            "wstg_with_automation": matrix["wstg_136"]["with_automation"],
            "wstg_manual_only": matrix["wstg_136"]["manual_only"],
        },
        "note": matrix["note"],
    }


def manual_guide_findings(*, only_uncovered: bool = True) -> list[Finding]:
    """Emit MANUAL findings with procedures for catalog entries (guided testing)."""
    matrix = build_implementation_matrix()
    out: list[Finding] = []
    for row in matrix["checklist_70"]["items"]:
        if only_uncovered and row["has_automation"]:
            continue
        proc = row["procedure"]
        out.append(
            Finding(
                check_id=f"manual.checklist.{row['catalog_id']}",
                title=f"[Manual] {row['title']}",
                status=Status.MANUAL,
                severity=Severity.MEDIUM,
                detail=proc["steps"],
                evidence={
                    "procedure": proc,
                    "workflow": row["workflow"],
                    "automated_checks": row["automated_checks"],
                },
                checklist_ids=[int(row["catalog_id"])],
                execution_mode=ExecutionMode.MANUAL.value,
                remediation=proc["remediation"],
                verification=proc["verification"],
            )
        )
    for row in matrix["wstg_136"]["items"]:
        if only_uncovered and row["has_automation"]:
            continue
        proc = row["procedure"]
        out.append(
            Finding(
                check_id=f"manual.wstg.{row['catalog_id']}",
                title=f"[Manual] {row['catalog_id']} {row['title']}",
                status=Status.MANUAL,
                severity=Severity.MEDIUM,
                detail=proc["steps"],
                evidence={
                    "procedure": proc,
                    "workflow": row["workflow"],
                    "automated_checks": row["automated_checks"],
                },
                wstg_ids=[str(row["catalog_id"])],
                execution_mode=ExecutionMode.MANUAL.value,
                remediation=proc["remediation"],
                verification=proc["verification"],
            )
        )
    return out
