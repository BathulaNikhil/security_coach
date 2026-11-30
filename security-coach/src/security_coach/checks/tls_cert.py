"""TLS certificate evidence (HTTPS targets only)."""

from __future__ import annotations

import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse

from ..models import ExecutionMode, Finding, Severity, Status
from .base import CheckContext, CheckSpec, register
from ._meta import map_for


def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or finding.checklist_ids)
    finding.wstg_ids = list(meta.get("wstg_ids") or finding.wstg_ids)
    finding.remediation_id = finding.check_id
    return finding


@register
class TlsCertificateCheck:
    check_id = "transport.tls_cert"
    title = "TLS certificate validity window"
    spec = CheckSpec(
        check_id="transport.tls_cert",
        title="TLS certificate validity window",
        execution_mode=ExecutionMode.AUTOMATED,
        checklist_ids=[46],
        wstg_ids=["WSTG-CRYP-01", "WSTG-CRYP-03"],
        category="CRYP",
        default_severity=Severity.HIGH,
        remediation="Use valid certificates from a trusted CA; automate renewal before expiry.",
        verification="Confirm notBefore/notAfter and chain trust in a TLS client.",
    )

    def run(self, ctx: CheckContext) -> Finding:
        parsed = urlparse(ctx.target_url if "://" in ctx.target_url else f"https://{ctx.target_url}")
        if parsed.scheme != "https":
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.NA,
                    severity=Severity.INFO,
                    detail="TLS certificate check applies to HTTPS targets only",
                    evidence={"scheme": parsed.scheme},
                    checklist_ids=[46],
                    wstg_ids=["WSTG-CRYP-01"],
                    execution_mode=ExecutionMode.AUTOMATED.value,
                    affected=ctx.target_url,
                )
            )
        host = parsed.hostname or ""
        port = parsed.port or 443
        try:
            ctx_ssl = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=10) as sock:
                with ctx_ssl.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
            not_after = cert.get("notAfter")
            # Example: 'Jun  1 12:00:00 2027 GMT'
            expires = (
                datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                if not_after
                else None
            )
            days = (expires - datetime.now(timezone.utc)).days if expires else None
            subject = dict(x[0] for x in cert.get("subject", ()))
            issuer = dict(x[0] for x in cert.get("issuer", ()))
            if days is not None and days < 0:
                status, detail = Status.FAIL, "Certificate is expired"
                sev = Severity.HIGH
            elif days is not None and days < 14:
                status, detail = Status.FAIL, f"Certificate expires in {days} days"
                sev = Severity.MEDIUM
            else:
                status, detail = Status.PASS, f"Certificate valid ({days} days remaining)"
                sev = Severity.INFO
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=status,
                    severity=sev,
                    detail=detail,
                    evidence={
                        "notAfter": not_after,
                        "days_remaining": days,
                        "subject": subject,
                        "issuer": issuer,
                    },
                    checklist_ids=[46],
                    wstg_ids=["WSTG-CRYP-01", "WSTG-CRYP-03"],
                    execution_mode=ExecutionMode.AUTOMATED.value,
                    affected=f"{host}:{port}",
                    remediation=self.spec.remediation,
                    verification=self.spec.verification,
                )
            )
        except Exception as exc:  # noqa: BLE001
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=f"TLS certificate probe failed: {exc}",
                    evidence={"error": str(exc)},
                    checklist_ids=[46],
                    wstg_ids=["WSTG-CRYP-01"],
                    execution_mode=ExecutionMode.AUTOMATED.value,
                    affected=host,
                )
            )
