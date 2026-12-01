"""Python security rules via AST (never executes code)."""

from __future__ import annotations

import ast
import re
from typing import Any, Iterable

from security_coach.models import ExecutionMode, Finding, Severity, Status

from ..fingerprint import finding_fingerprint
from ..parsers.python_ast import parse_python
from ..snippet_redact import redact_snippet


def _finding(
    *,
    rule_id: str,
    title: str,
    path: str,
    line: int | None,
    detail: str,
    severity: Severity = Severity.HIGH,
    checklist: list[int] | None = None,
    wstg: list[str] | None = None,
    confidence: str = "MEDIUM",
    snippet: str = "",
) -> Finding:
    fp = finding_fingerprint(rule_id=rule_id, rel_path=path, snippet=snippet or detail)
    return Finding(
        check_id=rule_id,
        title=title,
        status=Status.FAIL,
        severity=severity,
        detail=detail,
        evidence={
            "path": path,
            "line": line,
            "line_start": line,
            "snippet_redacted": redact_snippet(snippet or detail, limit=160),
            "confidence": confidence,
            "fingerprint": fp,
            "engine": "static",
            "analysis": "python_ast",
        },
        checklist_ids=list(checklist or []),
        wstg_ids=list(wstg or []),
        remediation_id=rule_id,
        execution_mode=ExecutionMode.AUTOMATED.value,
        affected=f"{path}:{line}" if line else path,
        remediation="Use parameterized APIs / safe libraries; see remediation catalog.",
        verification="Re-run assess-repo and confirm this fingerprint is resolved.",
    )


def _is_sqlish(s: str) -> bool:
    u = s.upper()
    return any(k in u for k in ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", " FROM "))


def analyze_python_security(files: Iterable[dict[str, Any]], *, rule_ids: set[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    want = rule_ids

    for item in files:
        rel = str(item.get("rel_path") or "")
        text = item.get("text")
        if not rel.endswith((".py", ".pyi")) or not isinstance(text, str):
            continue
        parsed = parse_python(rel, text)
        if not parsed.ok or parsed.tree is None:
            continue
        tree = parsed.tree

        for node in ast.walk(tree):
            # SQL: cursor.execute("... %s" % x) or f"SELECT {x}" or "SELECT " + x
            # Also flag execute(name) when name was assigned a dynamic SQL-ish expression in-file.
            if "static.python.sql_injection" in (want or {"static.python.sql_injection"}):
                if isinstance(node, ast.Call) and _call_endswith(node, "execute"):
                    dyn = False
                    if node.args and _looks_dynamic_sql(node.args[0]):
                        dyn = True
                    elif node.args and isinstance(node.args[0], ast.Name):
                        # Heuristic: prior assignment to this name used concat/format/f-string
                        if _assigned_dynamic_sql(tree, node.args[0].id):
                            dyn = True
                    if dyn:
                        out.append(
                            _finding(
                                rule_id="static.python.sql_injection",
                                title="Python SQL injection (dynamic query)",
                                path=rel,
                                line=getattr(node, "lineno", None),
                                detail="SQL execute with dynamically built string (not a bound parameter-only call).",
                                checklist=[16],
                                wstg=["WSTG-INJT-05"],
                                snippet=ast.get_source_segment(text, node) or "",
                            )
                        )

            if "static.python.command_injection" in (want or {"static.python.command_injection"}):
                if isinstance(node, ast.Call):
                    name = _call_name(node)
                    if name in {"os.system", "os.popen"} or name.endswith("subprocess.call") or name.endswith(
                        "subprocess.run"
                    ) or name.endswith("subprocess.Popen"):
                        if _has_shell_true(node) or name in {"os.system", "os.popen"}:
                            if _has_non_literal_arg(node):
                                out.append(
                                    _finding(
                                        rule_id="static.python.command_injection",
                                        title="Python command injection risk",
                                        path=rel,
                                        line=getattr(node, "lineno", None),
                                        detail=f"Dynamic command via {name}",
                                        checklist=[17],
                                        wstg=["WSTG-INJT-12"],
                                        snippet=ast.get_source_segment(text, node) or name,
                                    )
                                )

            if "static.python.unsafe_deserialize" in (want or {"static.python.unsafe_deserialize"}):
                if isinstance(node, ast.Call):
                    name = _call_name(node)
                    if name in {"pickle.loads", "pickle.load", "yaml.load", "marshal.loads"}:
                        # yaml.safe_load is OK
                        if name == "yaml.load" or name.startswith("pickle") or name.startswith("marshal"):
                            out.append(
                                _finding(
                                    rule_id="static.python.unsafe_deserialize",
                                    title="Unsafe deserialization",
                                    path=rel,
                                    line=getattr(node, "lineno", None),
                                    detail=f"Use of {name}",
                                    checklist=[52],
                                    snippet=name,
                                )
                            )

            if "static.python.path_traversal" in (want or {"static.python.path_traversal"}):
                if isinstance(node, ast.Call):
                    name = _call_name(node)
                    if name in {"open", "pathlib.Path"} or name.endswith(".open"):
                        if node.args and not isinstance(node.args[0], ast.Constant):
                            # Only flag if joined with request-like names nearby — keep medium confidence
                            src = ast.get_source_segment(text, node) or ""
                            if re.search(r"request|user|filename|path", src, re.I):
                                out.append(
                                    _finding(
                                        rule_id="static.python.path_traversal",
                                        title="Potential path traversal",
                                        path=rel,
                                        line=getattr(node, "lineno", None),
                                        detail="Non-literal path involving user-like identifiers",
                                        severity=Severity.MEDIUM,
                                        confidence="LOW",
                                        checklist=[18],
                                        snippet=src[:160],
                                    )
                                )

            if "static.python.weak_hash" in (want or {"static.python.weak_hash"}):
                if isinstance(node, ast.Call):
                    name = _call_name(node)
                    if name in {"hashlib.md5", "hashlib.sha1"}:
                        src = ast.get_source_segment(text, node) or ""
                        if re.search(r"password|passwd|pwd", src, re.I) or _nearby_password(text, getattr(node, "lineno", 1)):
                            out.append(
                                _finding(
                                    rule_id="static.python.weak_hash",
                                    title="Weak password hashing",
                                    path=rel,
                                    line=getattr(node, "lineno", None),
                                    detail=f"{name} used in password context — use bcrypt/argon2/scrypt",
                                    checklist=[4],
                                    snippet=src[:160],
                                )
                            )

            if "static.python.ssrf_urlopen" in (want or {"static.python.ssrf_urlopen"}):
                if isinstance(node, ast.Call):
                    name = _call_name(node)
                    if name in {"urllib.request.urlopen", "requests.get", "requests.post", "httpx.get"}:
                        if node.args and not isinstance(node.args[0], ast.Constant):
                            out.append(
                                _finding(
                                    rule_id="static.python.ssrf_urlopen",
                                    title="SSRF-prone outbound request",
                                    path=rel,
                                    line=getattr(node, "lineno", None),
                                    detail=f"Non-literal URL to {name}",
                                    severity=Severity.MEDIUM,
                                    confidence="LOW",
                                    wstg=["WSTG-INJT-19"],
                                    snippet=ast.get_source_segment(text, node) or name,
                                )
                            )

        if "static.python.debug_true" in (want or {"static.python.debug_true"}):
            if re.search(r"(?m)^\s*DEBUG\s*=\s*True\b", text) or re.search(
                r"app\.run\([^)]*debug\s*=\s*True", text
            ):
                line = 1
                for i, ln in enumerate(text.splitlines(), 1):
                    if "DEBUG" in ln and "True" in ln or "debug=True" in ln:
                        line = i
                        break
                out.append(
                    _finding(
                        rule_id="static.python.debug_true",
                        title="Debug mode enabled",
                        path=rel,
                        line=line,
                        detail="DEBUG=True or app.run(debug=True) found",
                        severity=Severity.MEDIUM,
                        checklist=[46],
                        snippet="DEBUG=True",
                    )
                )

    return out[:200]


def _call_name(node: ast.Call) -> str:
    f = node.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        parts: list[str] = []
        cur: Any = f
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _call_endswith(node: ast.Call, suffix: str) -> bool:
    return _call_name(node).endswith(suffix)


def _looks_dynamic_sql(arg: ast.AST) -> bool:
    if isinstance(arg, ast.JoinedStr):  # f-string
        return True
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
        return True
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and _is_sqlish(arg.value):
        return False  # literal SQL only — not flagged
    return False


def _has_shell_true(node: ast.Call) -> bool:
    for kw in node.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _has_non_literal_arg(node: ast.Call) -> bool:
    for a in node.args:
        if not isinstance(a, (ast.Constant, ast.List)):
            return True
        if isinstance(a, ast.List) and any(not isinstance(elt, ast.Constant) for elt in a.elts):
            return True
    return False


def _nearby_password(text: str, lineno: int) -> bool:
    lines = text.splitlines()
    lo = max(0, lineno - 3)
    hi = min(len(lines), lineno + 2)
    chunk = "\n".join(lines[lo:hi])
    return bool(re.search(r"password|passwd|pwd", chunk, re.I))


def _assigned_dynamic_sql(tree: ast.AST, name: str) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if name in targets and _looks_dynamic_sql(node.value):
                return True
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id == name and node.value is not None and _looks_dynamic_sql(node.value):
                return True
    return False
