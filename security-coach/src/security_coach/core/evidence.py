"""Structured evidence with redaction, integrity, freshness, and validation."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

EVIDENCE_TYPES = frozenset(
    {
        "http_header",
        "http_status",
        "file_snippet",
        "config",
        "manual_note",
        "probe_result",
    }
)

_SECRET_ASSIGN = re.compile(
    r"(?i)\b(api[_-]?key|apikey|password|passwd|secret|token|access[_-]?key|private[_-]?key|"
    r"auth[_-]?token|bearer|client[_-]?secret|aws_secret_access_key|database_url|"
    r"connection[_-]?string)\b(\s*[=:]\s*)([^\s'\"#,;]+|'[^']*'|\"[^\"]*\")"
)
_AWS_ACCESS_KEY = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")
_BEARER = re.compile(r"(?i)(authorization\s*:\s*bearer\s+)(\S+)")
_JWT_LIKE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
)
_PEM_BLOCK = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
    r".*?"
    r"-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----",
    re.DOTALL,
)
_GENERIC_LONG_TOKEN = re.compile(
    r"(?i)(secret|token|password|api[_-]?key)\b([^A-Za-z0-9]{0,3})([A-Za-z0-9_\-/+=]{20,})"
)
_REDACTED = "[REDACTED]"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def redact_secrets(text: str) -> str:
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return ""
    out = _PEM_BLOCK.sub(
        "-----BEGIN *** PRIVATE KEY-----\n[REDACTED]\n-----END *** PRIVATE KEY-----",
        text,
    )
    out = _AWS_ACCESS_KEY.sub("AKIA****************", out)
    out = _BEARER.sub(r"\1[REDACTED]", out)
    out = _JWT_LIKE.sub("[REDACTED_JWT]", out)
    out = _SECRET_ASSIGN.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACTED}", out)
    out = _GENERIC_LONG_TOKEN.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACTED}", out)
    if len(out) > 4000:
        out = out[:4000] + "…[truncated]"
    return out


def _looks_like_raw_secret(text: str) -> bool:
    if not text:
        return False
    if _AWS_ACCESS_KEY.search(text):
        return True
    if _PEM_BLOCK.search(text):
        return True
    if _JWT_LIKE.search(text):
        return True
    if re.search(r"(?i)authorization\s*:\s*bearer\s+(?!\[REDACTED\])\S{8,}", text):
        return True
    if _SECRET_ASSIGN.search(text) and _REDACTED not in text:
        if redact_secrets(text) != text:
            return True
    return False


@dataclass
class EvidenceRecord:
    """Phase 1 evidence — redacted content + integrity metadata."""

    evidence_id: str
    assessment_id: str
    association: str
    source: str
    collected_at: str
    evidence_type: str
    content_redacted: str
    integrity_hash: str
    freshness: str = "fresh"
    verification_status: str = "unverified"
    meta: dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def create(
        *,
        assessment_id: str,
        association: str,
        source: str,
        evidence_type: str,
        content: str,
        meta: dict[str, Any] | None = None,
        freshness: str = "fresh",
    ) -> EvidenceRecord:
        if evidence_type not in EVIDENCE_TYPES:
            raise ValueError(f"unsupported evidence_type: {evidence_type}")
        redacted = redact_secrets(content)
        digest = hashlib.sha256(redacted.encode("utf-8")).hexdigest()
        return EvidenceRecord(
            evidence_id=str(uuid4()),
            assessment_id=assessment_id,
            association=association,
            source=source,
            collected_at=_now(),
            evidence_type=evidence_type,
            content_redacted=redacted,
            integrity_hash=digest,
            freshness=freshness,
            meta=meta or {},
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_dict(data: dict[str, Any]) -> EvidenceRecord:
        content = str(
            data.get("content_redacted")
            or data.get("summary")
            or ""
        )
        integrity = str(data.get("integrity_hash") or "")
        if content and not integrity:
            integrity = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return EvidenceRecord(
            evidence_id=str(data.get("evidence_id") or uuid4()),
            assessment_id=str(data.get("assessment_id") or ""),
            association=str(data.get("association") or ""),
            source=str(data.get("source") or ""),
            collected_at=str(data.get("collected_at") or ""),
            evidence_type=str(data.get("evidence_type") or "probe_result"),
            content_redacted=content,
            integrity_hash=integrity,
            freshness=str(data.get("freshness") or "fresh"),
            verification_status=str(data.get("verification_status") or "unverified"),
            meta=dict(data.get("meta") or data.get("data") or {}),
        )


def validate_evidence(evidence: EvidenceRecord | dict[str, Any]) -> list[str]:
    if isinstance(evidence, dict):
        rec = EvidenceRecord.from_dict(evidence)
    else:
        rec = evidence

    errors: list[str] = []
    eid = rec.evidence_id or "<missing-id>"
    if not rec.assessment_id:
        errors.append(f"{eid}: assessment_id required")
    if not rec.association:
        errors.append(f"{eid}: association (finding/control) required")
    if rec.evidence_type not in EVIDENCE_TYPES:
        errors.append(f"{eid}: evidence_type must be one of {sorted(EVIDENCE_TYPES)}")
    if not (rec.content_redacted or "").strip():
        errors.append(f"{eid}: content_redacted required")
    if _looks_like_raw_secret(rec.content_redacted):
        errors.append(f"{eid}: raw secrets must not be stored")
    if not rec.integrity_hash:
        errors.append(f"{eid}: integrity_hash required")
    return errors
