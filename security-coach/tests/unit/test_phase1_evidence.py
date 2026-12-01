"""Phase 1 — evidence redaction and validation."""

from security_coach.core.evidence import (
    EvidenceRecord,
    redact_secrets,
    validate_evidence,
)


def test_redact_password_and_aws_key():
    raw = "password=supersecret123 AKIAIOSFODNN7EXAMPLE"
    out = redact_secrets(raw)
    assert "supersecret123" not in out
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "REDACTED" in out or "****" in out


def test_evidence_create_hashes_and_validates():
    ev = EvidenceRecord.create(
        assessment_id="a1",
        association="f1",
        source="dynamic",
        evidence_type="probe_result",
        content="header X-Frame-Options: DENY",
    )
    assert ev.integrity_hash
    assert validate_evidence(ev) == []


def test_evidence_rejects_missing_association():
    ev = EvidenceRecord.create(
        assessment_id="a1",
        association="f1",
        source="dynamic",
        evidence_type="http_status",
        content="200",
    )
    ev.association = ""
    assert validate_evidence(ev)


def test_private_key_redacted():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/TESTKEY\n-----END RSA PRIVATE KEY-----"
    out = redact_secrets(pem)
    assert "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn" not in out
    assert "REDACTED" in out
