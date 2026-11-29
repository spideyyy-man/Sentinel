# Secure Express API (Sample Control Project)

A lightweight, multi-file Express.js order and billing API structured identically to the vulnerable Express sample, demonstrating secure engineering controls across routes, controllers, and services.

## Security Controls Demonstrated
- **Parameterized SQL queries** (`$1` placeholders) in `src/services/orderService.js`.
- **Safe command invocation** with `child_process.execFile(..., { shell: false })` and strict allowlist validation in `src/services/exportService.js`.
- **Authentication and object-level ownership enforcement** (`requireAuth` + `invoice.ownerId === req.user.id`) in `src/controllers/invoiceController.js`.
- **Security headers and explicit origin configuration** in `src/app.js`.
