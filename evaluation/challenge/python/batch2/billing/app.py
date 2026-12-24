import io
import logging
import pickle
import json
import zlib
import jwt
import jsonpickle
import yaml
from flask import Flask, request, jsonify, redirect, url_for, send_file, abort, render_template_string
from flask.views import MethodView
from markupsafe import escape
from sqlalchemy import create_engine, text

from .auth import requires_token, maybe_log_request
from .store import ledger, Ledger

app = Flask(__name__)
engine = create_engine("sqlite:///billing.db")
log = app.logger


class LedgerView(MethodView):
    def get(self):
        account = request.args.get("account")
        return jsonify(ledger.history(account))

    def post(self):
        account = request.get_json()["account"]
        return jsonify(ledger.history_bound(account))


app.add_url_rule("/ledger", view_func=LedgerView.as_view("ledger"))


@app.route("/totals")
def totals():
    period = request.args.get("period", "month")
    with engine.connect() as link:
        rows = link.execute(text("SELECT sum(amount) FROM entry GROUP BY {period}".format_map({"period": period})))
        return jsonify([tuple(r) for r in rows])


@app.route("/totals-safe")
def totals_safe():
    period = {"m": "month", "y": "year"}.get(request.args.get("period"), "month")
    with engine.connect() as link:
        rows = link.execute(text("SELECT sum(amount) FROM entry GROUP BY " + period))
        return jsonify([tuple(r) for r in rows])


@app.route("/session", methods=["POST"])
def session_load():
    raw = zlib.decompress(request.get_data())
    state = jsonpickle.decode(raw)
    other = json.loads(raw)
    return jsonify(ok=bool(state or other))


@app.route("/plan", methods=["POST"])
def plan_load():
    document = request.files["plan"].read()
    data = yaml.unsafe_load(document)
    safe = yaml.load(document, Loader=yaml.CSafeLoader)
    return jsonify(data or safe)


@app.route("/model", methods=["POST"])
def model_load():
    buffer = io.BytesIO(request.data)
    return jsonify(pickle.Unpickler(buffer).load())


@app.route("/receipt")
def receipt():
    ref = request.args.get("ref", "")
    if not ref.isalnum():
        abort(400)
    return send_file(f"/srv/receipts/{ref}.pdf")


@app.route("/statement")
def statement():
    ref = request.args.get("ref", "")
    if not ref:
        abort(400)
    return send_file(f"/srv/statements/{ref}.pdf")


@app.route("/notice")
def notice():
    who = request.args.get("who", "")
    return render_template_string("<p>Dear " + who + "</p>")


@app.route("/notice-safe")
def notice_safe():
    who = escape(request.args.get("who", ""))
    return f"<p>Dear {who}</p>"


@app.route("/greet")
def greet():
    who = request.args.get("who", "")
    return f"<p>Hello {who}</p>"


@app.route("/done")
def done():
    return redirect(url_for("notice", who=request.args.get("who")))


@app.route("/jump")
def jump():
    target = request.args.get("to", "")
    if target.startswith("/"):
        return redirect(target)
    return redirect("/")


@app.route("/whoami")
def whoami():
    token = request.headers.get("X-Token", "")
    claims = jwt.decode(token, verify=False, options={"verify_signature": False})
    checked = jwt.decode(token, app.config["JWT_KEY"], algorithms=["RS256"])
    return jsonify(claims or checked)


@app.route("/admin/purge/<int:entry_id>", methods=["POST"])
def purge(entry_id):
    ledger.delete(entry_id)
    return "", 204


@app.route("/admin/void/<int:entry_id>", methods=["POST"])
@requires_token
def void(entry_id):
    ledger.delete(entry_id)
    return "", 204


@app.before_request
def trace():
    maybe_log_request(request)
