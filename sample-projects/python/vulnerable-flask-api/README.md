# Vulnerable Flask API (Sample Project)

A lightweight, multi-file Python Flask billing and diagnostics API designed to demonstrate Sentinel's Python 3 AST parser, module graph resolver, cross-file taint engine, and object-level authorization analysis.

## Architecture
- `app.py` — Flask application entrypoint and blueprint registration.
- `routes/orders.py` — Customer order search and invoice retrieval endpoints.
- `db/order_queries.py` — SQLite query helper for customer orders.
- `routes/diagnostics.py` — Network diagnostics endpoint.
- `services/diagnostics_service.py` — Host reachability check helper.
- `routes/portal.py` — Customer portal Jinja2 rendering and XML catalog import routes.
- `templates/profile.html` — Jinja2 template demonstrating `|safe` raw HTML and unvalidated `href` attribute sinks.
- `services/xml_importer.py` — `lxml.etree` XML parser configured with `resolve_entities=True` and `no_network=False`.
- `requirements.txt` — Minimal pinned PyPI manifest (never installed).

## Safety Notice
This project is intentionally vulnerable for static security demonstration only. Sentinel parses these `.py` files strictly via isolated `python3 -I` `ast.parse()` and inspects templates statically—dependencies are never installed and code or XML payloads are never executed.
