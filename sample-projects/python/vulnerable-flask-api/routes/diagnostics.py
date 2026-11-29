from flask import Blueprint, jsonify, request
from services.diagnostics_service import run_host_check

diagnostics_bp = Blueprint("diagnostics", __name__)


@diagnostics_bp.route("/api/diagnostics/ping")
def ping_host():
    target_host = request.args.get("host", "")
    output = run_host_check(target_host)
    return jsonify({"host": target_host, "output": output})
