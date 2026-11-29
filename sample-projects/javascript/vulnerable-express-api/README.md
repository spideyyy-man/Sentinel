# Vulnerable Express API (Sample Project)

A lightweight, multi-file Express.js order and billing API designed to demonstrate Sentinel's JavaScript/TypeScript static AST and cross-file data-flow analysis.

## Architecture
- `src/app.js` — Express application setup and router mounting.
- `src/routes/ordersRoute.js` — HTTP endpoints for order search, report export, and invoice lookup.
- `src/services/orderService.js` — Database query helper for customer order searches.
- `src/services/exportService.js` — Archive export helper invoking system utilities.
- `src/controllers/invoiceController.js` — Invoice retrieval handler.

## Safety Notice
This project is intentionally vulnerable for static security demonstration only. Sentinel inspects these files strictly statically—dependencies are never installed and code is never executed.
