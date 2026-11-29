from flask import Blueprint, jsonify, request
from flask_login import login_required
from services.diagnostics_service import ALLOWED_HOSTS, run_host_check

diagnostics_bp = Blueprint("diagnostics", __name__)


@diagnostics_bp.route("/api/diagnostics/ping")
@login_required
def ping_host():
    requested_host = request.args.get("host", "").strip()
    if requested_host not in ALLOWED_HOSTS:
        return jsonify({"error": "Host not permitted"}), 400
    output = run_host_check(requested_host)
    return jsonify({"host": requested_host, "output": output})
