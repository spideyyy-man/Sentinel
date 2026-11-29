from flask import Blueprint, jsonify, request
from db.order_queries import find_orders_by_customer

orders_bp = Blueprint("orders", __name__)


class Invoice:
    query = None


@orders_bp.route("/api/orders/search")
def search_orders():
    customer = request.args.get("customer", "")
    rows = find_orders_by_customer(customer)
    return jsonify({"orders": rows})


@orders_bp.route("/api/invoices/<int:invoice_id>")
def get_invoice(invoice_id):
    invoice = Invoice.query.get(invoice_id)
    if not invoice:
        return jsonify({"error": "Invoice not found"}), 404
    return jsonify({"invoice_id": invoice_id})
