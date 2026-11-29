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


def parse_single_file(path, content):
    try:
        # Remove UTF-8 BOM if present to avoid spurious SyntaxError on line 1
        if content.startswith("\ufeff"):
            content = content[1:]
        tree = ast.parse(content, filename=path, type_comments=False)
        state = {"truncated": False}
        serialized = serialize_node(tree, 0, state)
        return {
            "path": path,
            "ok": True,
            "ast": serialized,
            "depthTruncated": state["truncated"],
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
    raw = sys.stdin.read()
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
