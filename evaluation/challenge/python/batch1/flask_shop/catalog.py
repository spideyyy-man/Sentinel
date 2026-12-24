from flask import Blueprint, request, jsonify

from .db import conn, run
from .filters import build_where, clean, pick_column

bp = Blueprint("catalog", __name__)


@bp.route("/search")
def search():
    term = request.args.get("q", "")
    rows = run("SELECT * FROM products " + build_where("name", term))
    return jsonify(rows)


@bp.route("/search2")
def search_bound():
    term = request.args.get("q", "")
    rows = run("SELECT * FROM products WHERE name = ?", (term,))
    return jsonify(rows)


@bp.route("/sku")
def sku():
    code = clean(request.args.get("code", ""))
    cur = conn().cursor()
    cur.execute(f"SELECT * FROM products WHERE sku = '{code}'")
    return jsonify(cur.fetchone())


@bp.route("/sorted")
def sorted_listing():
    order = pick_column(request.args.get("sort", "name"))
    cur = conn().cursor()
    cur.execute(f"SELECT * FROM products ORDER BY {order}")
    return jsonify(cur.fetchall())


@bp.route("/sorted-raw")
def sorted_raw():
    order = clean(request.args.get("sort", "name"))
    cur = conn().cursor()
    cur.execute("SELECT * FROM products ORDER BY {}".format(order))
    return jsonify(cur.fetchall())


@bp.route("/page/<int:page>")
def page(page):
    limit = int(request.args.get("limit", "20"))
    cur = conn().cursor()
    cur.execute("SELECT * FROM products LIMIT %d OFFSET %d" % (limit, page * limit))
    return jsonify(cur.fetchall())
