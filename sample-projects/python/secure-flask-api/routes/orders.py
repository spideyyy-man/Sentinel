import re
from flask import Blueprint, abort, jsonify, request, send_from_directory
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename
from db.order_queries import find_orders_by_customer

orders_bp = Blueprint("orders", __name__)
STATEMENTS_DIR = "/srv/statements"


class Invoice:
    query = None


@orders_bp.route("/api/orders/search")
@login_required
def search_orders():
    customer = request.args.get("customer", "").strip()
    if not re.fullmatch(r"[a-zA-Z0-9 _-]{1,64}", customer):
        return jsonify({"error": "Invalid customer filter"}), 400
    rows = find_orders_by_customer(customer, current_user.id)
    return jsonify({"orders": rows})


@orders_bp.route("/api/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):
    invoice = Invoice.query.filter_by(id=invoice_id, owner_id=current_user.id).first()
    if not invoice:
        abort(404)
    if invoice.owner_id != current_user.id:
        abort(403)
    return jsonify({"invoice_id": invoice.id})


@orders_bp.route("/api/statements/download")
@login_required
def download_statement():
    raw_name = request.args.get("file", "")
    safe_name = secure_filename(raw_name)
    if not safe_name:
        abort(400)
    return send_from_directory(STATEMENTS_DIR, safe_name, as_attachment=True)
