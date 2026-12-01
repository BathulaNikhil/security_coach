"""High-confidence secret pattern detection (values redacted in evidence)."""

from __future__ import annotations

import re
from typing import Any, Iterable

from security_coach.models import ExecutionMode, Finding, Severity, Status

# Checklist: 3 Hardcoded secrets, 13 Secrets in git
_SECRET_CHECKLIST = [3, 13]
# Secrets are checklist #3/#13 — CRYP-01 is Weak TLS; do not overclaim WSTG mapping.
_SECRET_WSTG: list[str] = []

# AWS Access Key ID (AKIA…) — high confidence
_AWS_ACCESS_KEY = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")

# PEM / PKCS private key headers
_PRIVATE_KEY_HEADER = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
)

# Generic api_key / apikey assignment (quoted or bare token)
_API_KEY_ASSIGN = re.compile(
    r"""(?i)\b(?:api[_-]?key|apikey)\b\s*[=:]\s*['"]?([A-Za-z0-9_\-]{16,})['"]?"""
)

_MAX_HITS_PER_FILE = 20
_MAX_FINDINGS = 100


def _rel(path: str) -> str:
    return path.replace("\\", "/")


def _hit(
    *,
    kind: str,
    rel_path: str,
    line_no: int,
    marker: str,
) -> dict[str, Any]:
    return {
        "kind": kind,
        "path": rel_path,
        "line": line_no,
        "marker": marker,  # redacted — never store raw secret material
    }


def scan_text_for_secrets(rel_path: str, text: str) -> list[dict[str, Any]]:
    """Return redacted hit dicts for high-confidence patterns."""
    hits: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if len(hits) >= _MAX_HITS_PER_FILE:
            break
        if _AWS_ACCESS_KEY.search(line):
            hits.append(
                _hit(
                    kind="aws_access_key_id",
                    rel_path=rel_path,
                    line_no=line_no,
                    marker="AKIA****************",
                )
            )
        if _PRIVATE_KEY_HEADER.search(line):
            hits.append(
                _hit(
                    kind="private_key_pem",
                    rel_path=rel_path,
                    line_no=line_no,
                    marker="-----BEGIN *** PRIVATE KEY-----",
                )
            )
        m = _API_KEY_ASSIGN.search(line)
        if m:
            hits.append(
                _hit(
                    kind="api_key_assignment",
                    rel_path=rel_path,
                    line_no=line_no,
                    marker="api_key=<REDACTED>",
                )
            )
    return hits


def analyze_secrets(files: Iterable[dict[str, Any]]) -> list[Finding]:
    """
    Scan scanned-file dicts: {"rel_path": str, "text": str}.

    Emits Fail findings with path + line; secret values are never retained.
    """
    all_hits: list[dict[str, Any]] = []
    for item in files:
        rel = _rel(str(item.get("rel_path") or ""))
        text = item.get("text")
        if not rel or not isinstance(text, str):
            continue
        # Skip obvious binary / lock noise for secret regexes
        if "\x00" in text[:1024]:
            continue
        all_hits.extend(scan_text_for_secrets(rel, text))
        if len(all_hits) >= _MAX_FINDINGS:
            all_hits = all_hits[:_MAX_FINDINGS]
            break

    if not all_hits:
        return [
            Finding(
                check_id="static.secret.none",
                title="No high-confidence hardcoded secrets detected",
                status=Status.PASS,
                severity=Severity.INFO,
                detail=(
                    "Bounded static scan found no AWS key IDs, private-key PEM headers, "
                    "or api_key= assignments. Not a guarantee — rotate if history may contain secrets."
                ),
                evidence={"hits": [], "patterns": ["aws_akia", "pem_private_key", "api_key_assign"]},
                checklist_ids=_SECRET_CHECKLIST,
                wstg_ids=list(_SECRET_WSTG),
                execution_mode=ExecutionMode.AUTOMATED.value,
                remediation="Keep secrets in a manager; block commits with secret scanning (pre-commit/CI).",
                verification="Re-run static secrets scan after removing any leaked material and rotating keys.",
            )
        ]

    by_kind: dict[str, list[dict[str, Any]]] = {}
    for h in all_hits:
        by_kind.setdefault(str(h["kind"]), []).append(h)

    findings: list[Finding] = []
    for kind, hits in by_kind.items():
        title = {
            "aws_access_key_id": "Hardcoded AWS access key ID pattern",
            "private_key_pem": "Private key PEM header in source",
            "api_key_assignment": "Hardcoded api_key assignment",
        }.get(kind, f"Secret-like pattern: {kind}")
        sev = Severity.CRITICAL if kind in ("aws_access_key_id", "private_key_pem") else Severity.HIGH
        findings.append(
            Finding(
                check_id=f"static.secret.{kind}",
                title=title,
                status=Status.FAIL,
                severity=sev,
                detail=(
                    f"{len(hits)} hit(s) of kind '{kind}'. Values redacted. "
                    "Maps to checklist #3 Hardcoded secrets and #13 Secrets in git."
                ),
                evidence={
                    "hit_count": len(hits),
                    "hits": hits[:50],
                    "redacted": True,
                },
                checklist_ids=_SECRET_CHECKLIST,
                wstg_ids=list(_SECRET_WSTG),
                execution_mode=ExecutionMode.AUTOMATED.value,
                affected="; ".join(sorted({f"{h['path']}:{h['line']}" for h in hits[:10]})),
                remediation=(
                    "Remove secrets from the tree, rotate/revoke exposed credentials, "
                    "and load secrets from environment or a secret manager at runtime."
                ),
                verification=(
                    "Confirm the paths no longer match secret patterns; verify rotation "
                    "in the provider console; keep .env / keys out of git."
                ),
            )
        )
    return findings
