"""Safe OpenAPI document load — no external $ref fetch, no YAML tag execution."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

MAX_SPEC_BYTES = 2_000_000
MAX_REF_DEPTH = 32
MAX_OPS = 500

_EXTERNAL_REF = re.compile(r"^(https?://|file:|\\\\|/|[A-Za-z]:\\)")


class OpenAPIParseError(ValueError):
    """Invalid or unsafe OpenAPI document."""


def spec_fingerprint(raw: bytes | str) -> str:
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    return hashlib.sha256(data).hexdigest()[:32]


def _load_yaml(text: str) -> Any:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError as exc:
        raise OpenAPIParseError(
            "YAML OpenAPI requires optional dependency PyYAML (pip install pyyaml). "
            "Prefer JSON (.json) specifications."
        ) from exc
    # SafeLoader only — no arbitrary Python object construction
    return yaml.safe_load(text)


def load_openapi_document(
    source: str | Path | dict[str, Any],
    *,
    max_bytes: int = MAX_SPEC_BYTES,
) -> dict[str, Any]:
    """
    Load OpenAPI 3.x from path or dict.

    Rejects external $ref by default during later resolution; this stage only parses.
    """
    if isinstance(source, dict):
        doc = source
        raw_for_fp = json.dumps(doc, sort_keys=True, ensure_ascii=False).encode("utf-8")
    else:
        path = Path(source).expanduser()
        if not path.is_file():
            raise OpenAPIParseError(f"openapi_file_not_found:{path}")
        raw = path.read_bytes()
        if len(raw) > max_bytes:
            raise OpenAPIParseError(f"openapi_too_large:{len(raw)}>{max_bytes}")
        text = raw.decode("utf-8", errors="replace")
        suffix = path.suffix.lower()
        if suffix in {".yaml", ".yml"}:
            doc = _load_yaml(text)
        else:
            try:
                doc = json.loads(text)
            except json.JSONDecodeError:
                # Allow YAML content in .json-less extension attempts
                if text.lstrip().startswith("{"):
                    raise OpenAPIParseError("openapi_invalid_json")
                doc = _load_yaml(text)
        raw_for_fp = raw

    if not isinstance(doc, dict):
        raise OpenAPIParseError("openapi_root_must_be_object")
    version = str(doc.get("openapi") or "")
    if not version.startswith("3."):
        raise OpenAPIParseError(f"unsupported_openapi_version:{version or 'missing'}")
    if "paths" in doc and not isinstance(doc.get("paths"), dict):
        raise OpenAPIParseError("openapi_paths_must_be_object")

    # Reject document that embeds clearly external refs at top-level scan
    _scan_external_refs(doc)

    doc["_security_coach_meta"] = {
        "fingerprint": spec_fingerprint(raw_for_fp),
        "openapi_version": version,
        "title": ((doc.get("info") or {}) if isinstance(doc.get("info"), dict) else {}).get("title"),
    }
    return doc


def _scan_external_refs(node: Any, *, path: str = "$") -> None:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and not ref.startswith("#/"):
            raise OpenAPIParseError(f"external_ref_rejected:{path}:{ref[:120]}")
        if isinstance(ref, str) and _EXTERNAL_REF.search(ref):
            raise OpenAPIParseError(f"external_ref_rejected:{path}:{ref[:120]}")
        for k, v in node.items():
            if k == "_security_coach_meta":
                continue
            _scan_external_refs(v, path=f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _scan_external_refs(v, path=f"{path}[{i}]")


def resolve_local_ref(doc: dict[str, Any], ref: str, *, stack: tuple[str, ...] = ()) -> Any:
    """Resolve `#/components/...` only. Detect cycles and depth limits."""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        raise OpenAPIParseError(f"external_or_invalid_ref:{ref[:120]}")
    if ref in stack:
        raise OpenAPIParseError(f"circular_ref:{ref}")
    if len(stack) >= MAX_REF_DEPTH:
        raise OpenAPIParseError("ref_depth_exceeded")
    parts = ref[2:].split("/")
    cur: Any = doc
    for part in parts:
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(cur, dict) or part not in cur:
            raise OpenAPIParseError(f"unresolved_ref:{ref}")
        cur = cur[part]
    if isinstance(cur, dict) and "$ref" in cur:
        return resolve_local_ref(doc, str(cur["$ref"]), stack=stack + (ref,))
    return cur


def deref(doc: dict[str, Any], node: Any, *, stack: tuple[str, ...] = ()) -> Any:
    """Shallow-dereference a node if it is a local $ref."""
    if isinstance(node, dict) and "$ref" in node and len(node) == 1:
        return resolve_local_ref(doc, str(node["$ref"]), stack=stack)
    return node
