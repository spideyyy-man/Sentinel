# Secure Flask API (Sample Control Project)

A lightweight, multi-file Python Flask billing and diagnostics API structured identically to the vulnerable Flask sample, demonstrating secure engineering practices across routes, services, and database helpers.

## Security Controls Demonstrated
- **Parameterized SQL queries** (`?` placeholders) in `db/order_queries.py`.
- **Allowlisted, shell-free subprocess invocation** (`shell=False`, fixed argument list) in `services/diagnostics_service.py`.
- **Authentication and object-level ownership enforcement** (`@login_required` + `invoice.owner_id == current_user.id`) in `routes/orders.py`.
- **Safe file download handling** (`secure_filename` + `send_from_directory`) in `routes/orders.py`.
- **Autoescaped Jinja2 template rendering & URL scheme allowlist** in `routes/portal.py` and `templates/profile.html`.
- **Hardened `lxml.etree.XMLParser`** (`resolve_entities=False, load_dtd=False, no_network=True`) in `services/xml_importer.py`.
- **Safe server configuration** (`debug=False`) in `app.py`.
