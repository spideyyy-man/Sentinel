"""
Sentinel Phase 9 — Safe Python 3 AST Bridge.

SECURITY INVARIANTS:
- Always invoked with `python3 -I` (isolated mode: ignores PYTHONPATH, user site-packages, and CWD).
- Strictly calls `ast.parse(source, filename=path)` — NEVER imports, compiles bytecode, execs, or evaluates scanned files.
- Catches SyntaxError, ValueError, TypeError, and RecursionError per file so malformed files never crash the scan.
- Preserves exact line and column spans (`lineno`, `col_offset`, `end_lineno`, `end_col_offset`) for every AST node.
"""

import ast
import json
import re
import sys

MAX_SERIALIZATION_DEPTH = 140

OP_BASE_TYPES = (ast.operator, ast.unaryop, ast.boolop, ast.cmpop, ast.expr_context)


def serialize_constant(value):
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, bytes):
        try:
            decoded = value.decode("utf-8", errors="replace")
        except Exception:
            decoded = repr(value)
        return {"__bytes__": True, "value": decoded[:2048]}
    if value is Ellipsis:
        return {"__ellipsis__": True}
    if isinstance(value, complex):
        return {"__complex__": True, "repr": repr(value)}
    return {"__other__": True, "repr": repr(value)[:512]}


def serialize_node(node, depth, state):
    if depth > MAX_SERIALIZATION_DEPTH:
        state["truncated"] = True
        return {"_type": "DepthTruncated"}

    if isinstance(node, OP_BASE_TYPES):
        return node.__class__.__name__

    if isinstance(node, ast.AST):
        node_type = node.__class__.__name__
        out = {"_type": node_type}

        lineno = getattr(node, "lineno", None)
        if lineno is not None:
            out["lineno"] = lineno
        col = getattr(node, "col_offset", None)
        if col is not None:
            out["col_offset"] = col
        end_lineno = getattr(node, "end_lineno", None)
        if end_lineno is not None:
            out["end_lineno"] = end_lineno
        end_col = getattr(node, "end_col_offset", None)
        if end_col is not None:
            out["end_col_offset"] = end_col

        if node_type == "Constant":
            out["value"] = serialize_constant(node.value)
            if node.kind is not None:
                out["kind"] = node.kind
            return out

        for field in node._fields:
            if field == "ctx":
                continue
            val = getattr(node, field, None)
            if val is None:
                out[field] = None
            elif isinstance(val, list):
                out[field] = [serialize_node(item, depth + 1, state) for item in val]
            elif isinstance(val, ast.AST):
                out[field] = serialize_node(val, depth + 1, state)
            elif isinstance(val, (str, int, float, bool)):
                out[field] = val
            else:
                out[field] = serialize_constant(val)
        return out

    if isinstance(node, list):
        return [serialize_node(item, depth + 1, state) for item in node]

    return serialize_constant(node)


PY2_PRINT = re.compile(r"(?m)^([ \t]*)print[ \t]+(?![(=])(.*?),?[ \t]*$")
PY2_EXCEPT = re.compile(r"(?m)^([ \t]*except[ \t]+[\w.]+)[ \t]*,[ \t]*(\w+)[ \t]*:")

# Python 3.14 (PEP 758): `except A, B, C:`; older interpreters want parentheses.
BARE_EXCEPT = re.compile(r"(?m)^([ \t]*except\*?[ \t]+)([\w.]+(?:[ \t]*,[ \t]*[\w.]+)+)[ \t]*:")


def recover_tree(content, path):
    """One bad line must not hide a whole file: rewrite Python 2 statements, then indent or blank what still fails.

    Line numbers are preserved. Returns None when more than a tenth of the file would have to go.
    """
    content = BARE_EXCEPT.sub(lambda m: m.group() if re.search(r",[ \t]*[a-z_]\w*[ \t]*:$", m.group()) else f"{m.group(1)}({m.group(2)}):", content)
    lines = PY2_EXCEPT.sub(r"\1 as \2:", PY2_PRINT.sub(r"\1print(\2)", content)).split("\n")
    nonblank = sum(1 for line in lines if line.strip())
    budget = min(40, max(2, nonblank // 10))
    dropped = 0
    while True:
        try:
            tree = ast.parse("\n".join(lines), filename=path, type_comments=False)
            return tree if dropped * 2 < nonblank else None
        except SyntaxError as exc:
            if dropped >= budget:
                return None
            at = min(exc.lineno or 1, len(lines)) - 1
            while at > 0 and lines[at].strip() in ("", "pass"):
                at -= 1
            indent = re.match(r"[ \t]*", lines[at]).group()
            previous = next((line for line in reversed(lines[:at]) if line.strip()), "")
            if previous.rstrip().endswith(":"):
                body = re.match(r"[ \t]*", previous).group() + "    "
                # An under-indented line is moved into its block, which keeps what it says.
                if "expected an indented block" in (exc.msg or "") and len(indent) < len(body) and lines[at].strip() != "pass":
                    lines[at] = body + lines[at].lstrip()
                    dropped += 1
                    continue
                indent = body
            # Blanking one end of a string would turn commented-out text into code.
            if (lines[at].count('"""') + lines[at].count("'''")) % 2:
                return None
            lines[at] = indent + "pass" if indent else ""
            dropped += 1


def parse_single_file(path, content):
    try:
        # Remove UTF-8 BOM if present to avoid spurious SyntaxError on line 1
        if content.startswith("\ufeff"):
            content = content[1:]
        recovered = False
        try:
            tree = ast.parse(content, filename=path, type_comments=False)
        except SyntaxError:
            tree = recover_tree(content, path)
            if tree is None:
                raise
            recovered = True
        state = {"truncated": False}
        serialized = serialize_node(tree, 0, state)
        return {
            "path": path,
            "ok": True,
            "ast": serialized,
            "depthTruncated": state["truncated"],
            "recovered": recovered,
        }
    except SyntaxError as exc:
        return {
            "path": path,
            "ok": False,
            "error": {
                "type": "SyntaxError",
                "message": exc.msg or str(exc),
                "line": exc.lineno or 1,
                "column": exc.offset or 0,
            },
        }
    except (ValueError, TypeError, RecursionError) as exc:
        return {
            "path": path,
            "ok": False,
            "error": {
                "type": exc.__class__.__name__,
                "message": str(exc),
                "line": 1,
                "column": 0,
            },
        }


def main():
    # Text mode would use the code page of the system, and on Windows one accented letter then loses the file.
    raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
    if not raw.strip():
        payload = {"files": []}
    else:
        payload = json.loads(raw)

    files = payload.get("files", [])
    results = []
    for entry in files:
        path = entry.get("path", "<unknown>")
        content = entry.get("content", "")
        results.append(parse_single_file(path, content))

    response = {
        "pythonVersion": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "versionTuple": [sys.version_info.major, sys.version_info.minor, sys.version_info.micro],
        "results": results,
    }
    sys.stdout.write(json.dumps(response, separators=(",", ":")))


if __name__ == "__main__":
    main()
