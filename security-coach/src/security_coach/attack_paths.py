"""Defensive attack-path explanations — no exploit payloads or attack recipes."""

from __future__ import annotations

from typing import Any

from .models import Finding, Severity, Status

# Generic defensive narratives keyed by check_id prefix / exact id.
_PATHS: dict[str, dict[str, str]] = {
    "static.secret": {
        "vulnerability": "Secrets or key material appear in tracked source or config.",
        "access": "Anyone with repo read access (clone, CI logs, forks, backups) can obtain the material.",
        "path": "Leak in VCS → credential reuse against cloud/API/DB → unauthorized actions as that identity.",
        "impact": "Account takeover of integrations, data exfiltration, or infra abuse until keys are rotated.",
        "remediation": (
            "Remove secrets from the tree and history where required; rotate/revoke at the provider; "
            "load secrets from a manager or sealed env at runtime; add pre-commit/CI secret scanning."
        ),
        "verify": (
            "Re-scan the repo for the same markers; confirm provider shows old keys revoked; "
            "ensure only placeholders remain in git."
        ),
    },
    "static.config.env": {
        "vulnerability": "Environment files with secret-like assignments are committed.",
        "access": "Repo readers and anyone who obtains a working tree or artifact that includes `.env`.",
        "path": "Committed `.env` → secret extraction → reuse against app backends or third parties.",
        "impact": "Credential exposure similar to hardcoded secrets; often includes DB URLs and API tokens.",
        "remediation": (
            "Stop tracking live `.env`; use `.env.example` with empty/placeholder values; "
            "rotate exposed values; deny dotfiles at the edge for deployed apps."
        ),
        "verify": "`.env` ignored; scan clean of secret KEY=value; runtime still loads secrets from a safe store.",
    },
    "static.config.dockerfile_user": {
        "vulnerability": "Container image may run as root if USER is missing or root-only.",
        "access": "After container breakout or a vulnerable process, root in the container widens blast radius.",
        "path": "App process as uid 0 → easier host/filesystem impact if the container is compromised.",
        "impact": "Higher privilege inside the container boundary; not proof of host escape by itself.",
        "remediation": "Add a non-root user and `USER` before CMD/ENTRYPOINT in the final image stage.",
        "verify": "Inspect image config / `docker inspect` User field; runtime process uid is not 0.",
    },
    "static.deps": {
        "vulnerability": "Dependencies may include known vulnerable packages (not asserted here).",
        "access": "Attackers exploit vulnerable library behavior reachable via your app’s attack surface.",
        "path": "Unpatched dependency → vulnerable code path exercised by crafted input or supply-chain abuse.",
        "impact": "Varies by advisory — from DoS to RCE or data exposure; use your SCA tool’s severity.",
        "remediation": (
            "Run package-manager SCA/audit on lockfiles, upgrade or replace affected packages, "
            "pin CI/build deps where practical. Do not invent CVE IDs."
        ),
        "verify": "Re-run the ecosystem audit; record tool-reported advisory IDs; confirm upgrades deployed.",
    },
    "exposure.env": {
        "vulnerability": "Web-accessible `.env` or env-like body can leak configuration secrets.",
        "access": "Unauthenticated HTTP clients who can reach the published URL path.",
        "path": "Public GET/HEAD of `/.env` → secret markers in response → credential reuse.",
        "impact": "Direct secret disclosure from production or staging origins.",
        "remediation": "Deny dotfiles at the reverse proxy; never deploy `.env` into web roots.",
        "verify": "`/.env` returns 404/403 without env-like bodies.",
    },
}


def _pick_template(finding: Finding) -> dict[str, str]:
    cid = (finding.check_id or "").lower()
    # Longest matching prefix wins
    best: dict[str, str] | None = None
    best_len = -1
    for key, tmpl in _PATHS.items():
        if (
            cid == key
            or cid.startswith(key + ".")
            or cid.startswith(key + "_")
            or (key.startswith("static.") and cid.startswith(key))
        ):
            if len(key) > best_len:
                best = tmpl
                best_len = len(key)
    if best:
        return best

    # Heuristic by title/checklist
    blob = f"{finding.title} {finding.detail}".lower()
    if "secret" in blob or "api_key" in blob or "private key" in blob:
        return _PATHS["static.secret"]
    if ".env" in blob:
        return _PATHS["static.config.env"]
    if "dependenc" in blob or "manifest" in blob or "sca" in blob:
        return _PATHS["static.deps"]
    if "docker" in blob and "user" in blob:
        return _PATHS["static.config.dockerfile_user"]

    return {
        "vulnerability": finding.title or "Control weakness identified by assessment",
        "access": "Depends on exposure — typically anyone who can reach the affected asset or code path.",
        "path": "Weak control → unauthorized read or action within the trust boundary of the finding.",
        "impact": f"Severity signal: {finding.severity.value if isinstance(finding.severity, Severity) else finding.severity}.",
        "remediation": finding.remediation
        or "Apply the secure baseline for this control; remove sensitive material from public/reachable surfaces.",
        "verify": finding.verification
        or "Re-run the assessment check and confirm Pass (or justified N/A) with evidence.",
    }


def explain_finding(finding: Finding) -> dict[str, Any]:
    """
    Explain vulnerability → access → path → impact → remediation → verify.

    Defensive coaching only — no exploit payloads, payloads lists, or step-by-step attacks.
    """
    tmpl = _pick_template(finding)
    status = finding.status.value if isinstance(finding.status, Status) else str(finding.status)
    severity = finding.severity.value if isinstance(finding.severity, Severity) else str(finding.severity)

    remediation = finding.remediation or tmpl["remediation"]
    verify = finding.verification or tmpl["verify"]

    return {
        "check_id": finding.check_id,
        "title": finding.title,
        "status": status,
        "severity": severity,
        "checklist_ids": list(finding.checklist_ids or []),
        "wstg_ids": list(finding.wstg_ids or []),
        "affected": finding.affected or "",
        "vulnerability": tmpl["vulnerability"],
        "access": tmpl["access"],
        "path": tmpl["path"],
        "impact": tmpl["impact"],
        "remediation": remediation,
        "verify": verify,
        "detail": (finding.detail or "")[:500],
        "policy": "defensive_only",
        "note": "Explanation omits exploit recipes; use remediation and verify to harden and confirm.",
    }


def explain_by_check_id(assessment_findings: list[Finding], check_id: str) -> dict[str, Any]:
    for f in assessment_findings:
        if f.check_id == check_id:
            body = explain_finding(f)
            return {
                "ok": True,
                "check_id": check_id,
                "attack_path": {
                    "vulnerability": body["vulnerability"],
                    "required_attacker_access": body["access"],
                    "weak_security_control": body["title"],
                    "potential_attack_path": body["path"],
                    "business_technical_impact": body["impact"],
                    "detection_evidence": body.get("detail") or body["note"],
                    "recommended_remediation": body["remediation"],
                    "verification_procedure": body["verify"],
                },
                **body,
            }
    return {"ok": False, "error": "finding_not_found", "detail": check_id}
