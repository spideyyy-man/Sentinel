# Sentinel Phase 10 — Known Limitations & Scope Boundaries

- **Scanner Version**: `1.5.0-phase10`
- **Engine Source SHA-256**: `0453d607d3a93091a3acd828beee7c7e1cef6e9f3b258aa9da67b22744283908`
- **Generated**: 2026-11-27T12:14:35.750Z

This document candidly records what Sentinel Phase 10 does **not** solve, where static approximations remain conservative, and what real-world failure modes were observed during evaluation.

## 1. Python SQL Injection & ORM Data-Flow Limitations

1. **Dynamic SQLAlchemy / Django ORM Metaprogramming**: Custom ORM query managers, dynamically constructed `Q(**kwargs)` unpacking from nested dicts, and custom database backend wrappers outside standard `cursor.execute`, `RawSQL`, `.raw()`, and `.extra()` may not be fully resolved statically.
2. **Third-Party Query Builders**: Non-standard query wrappers that build SQL across serialized RPC layers, database stored procedures, or dynamically loaded plugins cannot be proven safe or unsafe purely statically.
3. **Aliased Mutable String Builders**: String accumulation via `list.append()` followed by `"".join()` across multiple modules beyond bounded call depth is only partially modeled.

## 2. Python Template Security Analyzer (Jinja2 & Django Templates) Limitations

1. **Dynamic Template Names**: Calls such as `render_template(user_selected_name)` or `render(request, template_map[key])` cannot statically bind a concrete template file. Sentinel records these in `templateRenderLinksUnresolved` instead of guessing.
2. **Custom Jinja2 Filters, Extensions & Context Processors**: Project-defined custom Jinja2 filters (registered via `app.template_filter`) or Django `@register.filter` / `@register.simple_tag` functions that emit raw HTML or perform custom sanitization are not executed; standard built-ins (`|safe`, `|e`, `|escape`, `|tojson`, `|urlencode`) and recognized HTML sanitizers (`bleach.clean`, `nh3.clean`, `markupsafe.escape`, `django.utils.html.escape`) are modeled.
3. **Dynamic Autoescape Configuration**: When `Environment(autoescape=...)` receives a runtime variable, feature flag, or unresolved config expression, Sentinel intentionally classifies findings as `Needs Review` (Medium/Low confidence) and increments `unresolvedAutoescapeConfigs` rather than overclaiming a Confirmed vulnerability.
4. **JavaScript & CSS Contexts Inside Templates**: Static analysis detects direct interpolation inside `<script>`, inline event handlers (`onclick="..."`), `javascript:`-capable URL attributes (`href`, `src`, `action`), and `<style>`, but does not execute a full nested JavaScript or CSS parser inside every HTML template.
5. **Bounded Inheritance & Include Traversal**: Template `extends` / `include` / `import` chains are capped (depth 8, max 500 templates per project) with cycle guards to guarantee deterministic termination on large repositories.

## 3. Python XXE & Unsafe XML Parsing Limitations

1. **Dynamic XML Parser Configuration**: When `lxml.etree.XMLParser(resolve_entities=flag)` or `xml.sax.make_parser()` receives runtime flags or environment-driven options that cannot be statically resolved, Sentinel emits a conservative `Needs Review` finding (`riskClassification: "unresolved_config"`).
2. **Stdlib `ElementTree` / `minidom` / `pulldom` vs True XXE**: Python 3's standard library XML parsers disable external general entities by default and are primarily vulnerable to XML entity expansion (Billion Laughs / Quadratic Blowup DoS, CWE-776) rather than local file disclosure XXE (CWE-611). Sentinel explicitly separates `xxe_enabled` (CWE-611) from `entity_expansion_dos` (CWE-776) to avoid overclaiming severity.
3. **Indirect XML Parsing Through Higher-Level Libraries**: Libraries wrapping XML internally (e.g., SOAP clients like `zeep`, SAML libraries like `python3-saml`, office document parsers like `openpyxl`/`python-docx`) are not modeled unless they directly invoke tracked XML parser APIs.
4. **Cross-File Parser Factories Beyond Call Depth**: Parser factory chains deeper than the bounded interprocedural resolution depth fall back to `unresolved_config`.

## 4. Real-World Triage Learnings (Authorization & Redirect Precision Gaps)

Forensic inspection of the 16 Phase 9 real-world candidate findings surfaced concrete precision and coverage gaps that remain open for future phases:
1. **Caller-Scoped Mutations Flagged as IDOR**: Endpoints that fetch a public object by slug and mutate only `current_user.profile` (e.g. favoriting/unfavoriting an article) caused 8 of the 14 false positives across Conduit Flask/Django apps.
2. **Helper-Delegated Ownership with Default Boolean Flags**: Helpers like Flask tutorial's `get_post(id, check_author=True)` comparing `post["author_id"] != g.user["id"]` need richer interprocedural default-arg ownership propagation.
3. **DRF ViewSet Action-Level Authorization Gaps**: While Conduit's favorite actions were false positives, manual inspection confirmed genuine unflagged DRF authorization gaps in `ArticleViewSet.update` and `CommentsDestroyAPIView.destroy` — modeling DRF `permission_classes` + `get_object()` / `check_object_permissions()` remains future work.
4. **URL Validation Helpers for Open Redirect**: Custom helpers calling `django.urls.resolve()` against route allowlists (e.g. Healthchecks `_allow_redirect`) and OAuth2 `oauthlib` `redirect_uri` checks are not yet modeled as open-redirect sanitizers.

## 5. Dependency Intelligence Limitations

1. **Offline Default**: Sentinel defaults to static offline dependency inventory so local scans remain fast, deterministic, and private without outbound network calls.
2. **Unresolved Version Ranges**: Unpinned specifiers (e.g. `requests>=2.31.0` without a matching lockfile entry) are intentionally excluded from opt-in OSV.dev PyPI queries because querying an unpinned range without installing packages would produce unverified false positives.
3. **Reachability Not Proven**: Even when opt-in OSV.dev lookup identifies a PyPI advisory on a pinned package version, Sentinel does not yet prove whether the vulnerable symbol inside that third-party package is reachable from application code.
