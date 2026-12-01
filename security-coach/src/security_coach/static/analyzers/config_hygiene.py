"""Config hygiene — committed .env secrets and Dockerfile USER notes."""

from __future__ import annotations

import re
from typing import Any, Iterable

from security_coach.models import ExecutionMode, Finding, Severity, Status

# Checklist: 2 Public .env files, 13 Secrets in git
_ENV_CHECKLIST = [2, 13]
_ENV_WSTG = ["WSTG-CONF-06"]

# High-signal KEY=value names in .env (values never stored)
_ENV_SECRET_KEYS = re.compile(
    r"(?im)^\s*(?:"
    r"PASSWORD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|"
    r"AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|DATABASE_URL|DB_PASSWORD|"
    r"JWT_SECRET|CLIENT_SECRET|AUTH_SECRET|ENCRYPTION_KEY"
    r")\s*=\s*\S+"
)

_USER_DIRECTIVE = re.compile(r"(?im)^\s*USER\s+(\S+)")


def _rel(path: str) -> str:
    return path.replace("\\", "/")


def _is_env_file(rel_path: str) -> bool:
    name = rel_path.rsplit("/", 1)[-1]
    if name == ".env" or name.startswith(".env."):
        # Allow documented templates without treating them as live secrets by name alone
        if name.endswith(".example") or name.endswith(".sample") or name.endswith(".template"):
            return False
        return True
    return False


def _is_dockerfile(rel_path: str) -> bool:
    name = rel_path.rsplit("/", 1)[-1]
    return name == "Dockerfile" or name.startswith("Dockerfile.")


def analyze_config_hygiene(files: Iterable[dict[str, Any]]) -> list[Finding]:
    """
    Fail for committed .env-like files with secret KEY=value patterns.
    INFO/MANUAL note when Dockerfile lacks a non-root USER (not an auto Fail).
    """
    findings: list[Finding] = []
    env_hits: list[dict[str, Any]] = []
    docker_notes: list[dict[str, Any]] = []

    for item in files:
        rel = _rel(str(item.get("rel_path") or ""))
        text = item.get("text")
        if not rel or not isinstance(text, str):
            continue

        if _is_env_file(rel):
            markers: list[str] = []
            for line_no, line in enumerate(text.splitlines(), start=1):
                if _ENV_SECRET_KEYS.search(line):
                    # Capture key name only
                    key = line.split("=", 1)[0].strip()
                    markers.append(key)
                    env_hits.append(
                        {
                            "path": rel,
                            "line": line_no,
                            "marker": f"{key}=<REDACTED>",
                        }
                    )
            if not markers and text.strip():
                # Present .env without clear secret keys — still a hygiene concern
                env_hits.append(
                    {
                        "path": rel,
                        "line": 1,
                        "marker": ".env_present_no_high_signal_keys",
                        "note": "Committed .env-like file; review for secrets",
                    }
                )

        if _is_dockerfile(rel):
            users = [m.group(1) for m in _USER_DIRECTIVE.finditer(text)]
            non_root = [u for u in users if u not in ("0", "root")]
            if not users or not non_root:
                docker_notes.append(
                    {
                        "path": rel,
                        "user_directives": users,
                        "issue": "no_non_root_user",
                    }
                )
            else:
                docker_notes.append(
                    {
                        "path": rel,
                        "user_directives": users,
                        "issue": None,
                    }
                )

    # --- .env findings ---
    secret_env = [h for h in env_hits if h.get("marker") != ".env_present_no_high_signal_keys"]
    present_only = [h for h in env_hits if h.get("marker") == ".env_present_no_high_signal_keys"]

    if secret_env:
        findings.append(
            Finding(
                check_id="static.config.env_secrets",
                title="Committed .env contains secret-like KEY=value pairs",
                status=Status.FAIL,
                severity=Severity.HIGH,
                detail=(
                    f"{len(secret_env)} secret-like assignment(s) in committed .env file(s). "
                    "Values redacted. Maps to checklist #2 Public .env files and #13 Secrets in git."
                ),
                evidence={"hits": secret_env[:50], "redacted": True},
                checklist_ids=_ENV_CHECKLIST,
                wstg_ids=list(_ENV_WSTG),
                execution_mode=ExecutionMode.AUTOMATED.value,
                affected="; ".join(sorted({f"{h['path']}:{h['line']}" for h in secret_env[:10]})),
                remediation=(
                    "Remove .env from version control; add to .gitignore; rotate exposed values; "
                    "use .env.example with placeholders only."
                ),
                verification="Confirm .env is ignored; repo history scrubbed/rotated; only placeholders remain in tree.",
            )
        )
    elif present_only:
        findings.append(
            Finding(
                check_id="static.config.env_present",
                title="Committed .env-like file present",
                status=Status.FAIL,
                severity=Severity.MEDIUM,
                detail=(
                    "A .env-like file is tracked without high-signal secret keys detected. "
                    "Still treat as checklist #2 / #13 risk until confirmed placeholder-only."
                ),
                evidence={"hits": present_only[:20]},
                checklist_ids=_ENV_CHECKLIST,
                wstg_ids=list(_ENV_WSTG),
                execution_mode=ExecutionMode.AUTOMATED.value,
                affected="; ".join(sorted({h["path"] for h in present_only})),
                remediation="Prefer .env.example; keep real secrets out of git.",
                verification="No live .env with secrets remains in the repository.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="static.config.env_clean",
                title="No committed .env secret patterns detected",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="Bounded scan found no .env files with secret-like KEY=value pairs.",
                evidence={"env_hits": []},
                checklist_ids=_ENV_CHECKLIST,
                wstg_ids=list(_ENV_WSTG),
                execution_mode=ExecutionMode.AUTOMATED.value,
                remediation="Keep using .env.example + secret manager; never commit live env files.",
                verification="Re-scan after adding env templates.",
            )
        )

    # --- Dockerfile USER (INFO / MANUAL-ish, Fail only for clear .env issues above) ---
    missing = [d for d in docker_notes if d.get("issue") == "no_non_root_user"]
    ok = [d for d in docker_notes if d.get("issue") is None]
    if missing:
        findings.append(
            Finding(
                check_id="static.config.dockerfile_user",
                title="Dockerfile may run as root (manual review)",
                status=Status.MANUAL,
                severity=Severity.INFO,
                detail=(
                    "No non-root USER directive found (or only USER root/0). "
                    "Informational — confirm a least-privilege user in the final stage. "
                    "No exact checklist-70 title for container USER; mapping left empty."
                ),
                evidence={"dockerfiles": missing, "guidance": "Add USER nonroot after installing packages"},
                checklist_ids=[],
                wstg_ids=[],
                execution_mode=ExecutionMode.HYBRID.value,
                affected="; ".join(d["path"] for d in missing),
                remediation="Create a non-root user in the image and switch with USER before CMD/ENTRYPOINT.",
                verification="Inspect image config / runtime user is not uid 0.",
            )
        )
    elif ok:
        findings.append(
            Finding(
                check_id="static.config.dockerfile_user_ok",
                title="Dockerfile declares a non-root USER",
                status=Status.PASS,
                severity=Severity.INFO,
                detail="At least one Dockerfile includes a non-root USER directive.",
                evidence={"dockerfiles": ok},
                checklist_ids=[],
                wstg_ids=[],
                execution_mode=ExecutionMode.AUTOMATED.value,
            )
        )
    # If no Dockerfiles at all — silent (N/A not forced)

    return findings
