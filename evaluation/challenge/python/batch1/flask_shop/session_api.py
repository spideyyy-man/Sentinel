import logging
import pickle
import base64
import json
import hmac
import hashlib
import yaml
from flask import Blueprint, request, current_app, jsonify
from flask_login import login_required, current_user

from .models import Order, User

bp = Blueprint("session", __name__)
log = logging.getLogger(__name__)


def decode_blob(raw):
    return base64.b64decode(raw)


def mask(value):
    return value[:2] + "***"


def describe(value):
    return "value=" + str(value)


@bp.route("/restore", methods=["POST"])
def restore():
    blob = decode_blob(request.form["state"])
    return jsonify(pickle.loads(blob))


@bp.route("/restore-json", methods=["POST"])
def restore_json():
    blob = decode_blob(request.form["state"])
    return jsonify(json.loads(blob))


@bp.route("/restore-signed", methods=["POST"])
def restore_signed():
    blob = decode_blob(request.form["state"])
    sig = request.headers.get("X-Sig", "")
    expected = hmac.new(current_app.secret_key, blob, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return "bad", 400
    return jsonify(pickle.loads(blob))


@bp.route("/config", methods=["POST"])
def import_config():
    return jsonify(yaml.load(request.data, Loader=yaml.Loader))


@bp.route("/config-safe", methods=["POST"])
def import_config_safe():
    return jsonify(yaml.load(request.data, Loader=yaml.SafeLoader))


@bp.route("/signin", methods=["POST"])
def signin():
    username = request.form["username"]
    password = request.form["password"]
    log.info("signin attempt for %s", username)
    log.debug("signin payload %s %s", username, password)
    log.info(describe(password))
    log.info("password length %d", len(password))
    log.info("password reset link sent to %s", username)
    return "", 204


@bp.route("/hook", methods=["POST"])
def hook():
    auth = request.headers.get("Authorization", "")
    log.warning(f"webhook auth header {auth}")
    log.warning(f"webhook auth header {mask(auth)}")
    log.info("headers: %s", dict(request.headers))
    api_key = current_app.config["PAYMENT_API_KEY"]
    print("using key", api_key)
    return "", 204


@bp.route("/orders/<int:order_id>")
@login_required
def order_detail(order_id):
    order = Order.query.get_or_404(order_id)
    return jsonify(order.to_dict())


@bp.route("/my-orders/<int:order_id>")
@login_required
def my_order_detail(order_id):
    order = Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()
    return jsonify(order.to_dict())


@bp.route("/profile", methods=["PATCH"])
@login_required
def update_profile():
    for key, value in request.json.items():
        setattr(current_user, key, value)
    return "", 204


@bp.route("/profile-safe", methods=["PATCH"])
@login_required
def update_profile_safe():
    for key, value in request.json.items():
        if key in {"display_name", "bio"}:
            setattr(current_user, key, value)
    return "", 204
