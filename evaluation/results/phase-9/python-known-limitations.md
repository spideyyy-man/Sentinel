# Sentinel Phase 9 — Python Analysis Known Limitations

- **Scanner Version**: `1.4.0-phase9`
- **Generated**: 2026-11-27T06:22:50.933Z

## 1. Python Parser & Runtime Dependencies
- **Local Python 3 Runtime Requirement**: Genuine AST parsing invokes the locally installed Python 3 interpreter in isolated mode (`python3 -I`, falling back to `python` or `py -3` on Windows). If no Python 3 binary is installed on the host machine, the Python adapter degrades gracefully to `unavailable` and discloses the failure in `AnalysisCompleteness` rather than falling back to regex matching.
- **Python 2 Legacy Syntax**: Python 2-only syntax (e.g., `print "x"`, `except E, e:`) fails `ast.parse()` in Python 3 and is counted under `filesParsedUnsuccessfully` without crashing the scan.
- **Parser Depth Ceiling**: Deeply nested synthetic expressions beyond the bridge serialization depth bound are truncated cleanly rather than overflowing the stack.

## 2. Module Resolution & Dynamic Python Constructs
- **Dynamic Imports**: Non-literal `importlib.import_module(var)`, `__import__(var)`, and runtime `sys.path.insert(...)` mutations cannot be statically resolved and are tracked as `modulesUnresolved`.
- **Metaprogramming & Dynamic Dispatch**: `getattr(obj, user_attr)`, runtime monkey-patching, metaclasses, descriptor protocols, `__getattr__`, and decorator factories that dynamically rewrite function signatures are only partially modeled.
- **Third-Party Library Internals**: Taint summaries cover common stdlib and framework APIs, but arbitrary third-party PyPI package internals are not downloaded or analyzed (external packages are explicitly separated from unresolved local modules).
- **Large Repository File Ceiling**: Sentinel's production ingestion ceiling (`maxFilesPerRepo = 800` in evaluation config) prioritizes backend routes, views, services, models, and manifests, but very large monorepos (e.g., `healthchecks/healthchecks` with 1,079 text files) still experience documented file truncation disclosed in `AnalysisCompleteness`.

## 3. Taint, Data-Flow & Rule Coverage Gaps
- **HTML / Jinja2 / Django Template ASTs**: Sentinel analyzes Python source files (`.py`), including `render_template_string()` and `jinja2.Template()`, but does **not** yet parse `.html` Jinja2/Django template files for `|safe` or `{% autoescape off %}` sinks (confirmed in OWASP PyGoat `PYGOAT-XSS-TEMPLATE-01`).
- **XML External Entity (XXE)**: Python XML parser rules (`xml.etree.ElementTree`, `lxml.etree`, `xml.sax`, `python-docx`) are not yet in the Phase 9 rule set (confirmed in `PYGOAT-XXE-01` and `VFA-XXE-DOCX-01`).
- **Semantic / Business-Logic Auth Flaws**: Client-trusted cookie flags (e.g., `request.cookies.get("admin") == "1"` in `PYGOAT-COOKIE-AUTH-01`), multi-step workflow abuse, and external database row-level security policies cannot be proven solely from local AST patterns.
- **Bounded Cross-File Exploration**: Interprocedural analysis enforces strict budgets (`MAX_CALL_DEPTH = 6`, `MAX_CROSS_FILE_FLOWS = 400`, `MAX_NODE_VISITS = 25000`). Across the 14 scanned Python repositories, 0 flows were skipped due to budgets and 0 repositories hit at least one budget bound (all disclosed in `python-analysis-completeness.json`).
- **SQLAlchemy / ORM Complex Query Builders**: Dynamic `Query.filter(text(...))` and string-built raw SQL are covered, while deeply wrapped custom repository layers with multi-hop dynamic query ASTs may remain partial.

## 4. Dependency Inventory vs Confirmed Advisories
- Phase 9's Python dependency inventory statically extracts direct, transitive, pinned, and unresolved specs from `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `Pipfile`, `Pipfile.lock`, and `uv.lock`.
- In deterministic offline evaluation mode, OSV advisory lookups are intentionally disabled; live PyPI OSV enrichment requires network access during normal scans and is always reported separately from raw inventory counts.
