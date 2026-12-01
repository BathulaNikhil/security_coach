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


def _parse_cert_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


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
                    negotiated_version = ssock.version()
                    cipher_info = ssock.cipher()
            not_after = cert.get("notAfter")
            not_before = cert.get("notBefore")
            expires = _parse_cert_time(not_after)
            begins = _parse_cert_time(not_before)
            now = datetime.now(timezone.utc)
            days = (expires - now).days if expires else None
            subject = dict(x[0] for x in cert.get("subject", ()))
            issuer = dict(x[0] for x in cert.get("issuer", ()))
            san = []
            for typ, val in cert.get("subjectAltName", ()) or ():
                if typ.lower() == "dns":
                    san.append(val)
            cipher_name = cipher_info[0] if cipher_info else None
            cipher_bits = cipher_info[2] if cipher_info and len(cipher_info) > 2 else None

            limitations = [
                "Negotiated TLS properties only — does not enumerate all server-offered protocols/ciphers",
                "Does not prove absence of weak protocol support",
                "Signature/key algorithm details depend on Python SSL peer cert fields",
            ]

            if begins and begins > now:
                status, detail = Status.FAIL, "Certificate is not yet valid"
                sev = Severity.HIGH
            elif days is not None and days < 0:
                status, detail = Status.FAIL, "Certificate is expired"
                sev = Severity.HIGH
            elif days is not None and days < 14:
                status, detail = Status.FAIL, f"Certificate expires in {days} days"
                sev = Severity.MEDIUM
            else:
                status, detail = Status.PASS, f"Certificate valid ({days} days remaining)"
                sev = Severity.INFO

            # Soft signal: very old negotiated protocol
            weak_negotiated = False
            if negotiated_version and negotiated_version.upper() in ("TLSv1", "TLSv1.1", "SSLv3"):
                weak_negotiated = True
                if status == Status.PASS:
                    status, detail = Status.FAIL, f"Negotiated weak TLS protocol {negotiated_version}"
                    sev = Severity.HIGH

            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=status,
                    severity=sev,
                    detail=detail,
                    evidence={
                        "notBefore": not_before,
                        "notAfter": not_after,
                        "days_remaining": days,
                        "subject": subject,
                        "issuer": issuer,
                        "san_dns": san[:20],
                        "negotiated": {
                            "version": negotiated_version,
                            "cipher": cipher_name,
                            "bits": cipher_bits,
                            "weak_protocol": weak_negotiated,
                        },
                        "tested": [
                            "certificate_validity_window",
                            "hostname_verification_via_default_context",
                            "negotiated_protocol_and_cipher",
                        ],
                        "not_tested": [
                            "full_protocol_downgrade_matrix",
                            "full_cipher_suite_enumeration",
                            "OCSP_stapling",
                            "CAA_DNS",
                        ],
                        "limitations": limitations,
                    },
                    checklist_ids=[46],
                    wstg_ids=["WSTG-CRYP-01", "WSTG-CRYP-03"],
                    execution_mode=ExecutionMode.AUTOMATED.value,
                    affected=f"{host}:{port}",
                    remediation=self.spec.remediation,
                    verification=self.spec.verification,
                )
            )
        except ssl.SSLCertVerificationError as exc:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    detail=f"TLS certificate verification failed: {exc}",
                    evidence={
                        "error": str(exc),
                        "error_type": "SSLCertVerificationError",
                        "tested": ["hostname_or_chain_verification"],
                        "not_tested": ["cipher_enumeration"],
                        "limitations": ["Handshake aborted before full cert metadata capture"],
                    },
                    checklist_ids=[46],
                    wstg_ids=["WSTG-CRYP-01", "WSTG-CRYP-03"],
                    execution_mode=ExecutionMode.AUTOMATED.value,
                    affected=host,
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
