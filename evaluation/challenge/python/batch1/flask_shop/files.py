import os
from flask import Blueprint, request, send_file, send_from_directory, abort
from werkzeug.utils import secure_filename

bp = Blueprint("files", __name__)
ROOT = "/srv/shop/uploads"


def resolve(name):
    return os.path.join(ROOT, name)


def resolve_checked(name):
    full = os.path.realpath(os.path.join(ROOT, name))
    if not full.startswith(ROOT + os.sep):
        abort(404)
    return full


def strip_dots(name):
    return name.replace("../", "")


@bp.route("/download")
def download():
    return send_file(resolve(request.args["name"]))


@bp.route("/download-checked")
def download_checked():
    return send_file(resolve_checked(request.args["name"]))


@bp.route("/preview")
def preview():
    name = strip_dots(request.args["name"])
    with open(os.path.join(ROOT, name)) as handle:
        return handle.read()


@bp.route("/thumb")
def thumb():
    name = secure_filename(request.args["name"])
    with open(os.path.join(ROOT, name), "rb") as handle:
        return handle.read()


@bp.route("/static-doc/<path:name>")
def static_doc(name):
    return send_from_directory(ROOT, name)


@bp.route("/remove", methods=["POST"])
def remove():
    target = request.form.get("file")
    os.remove(os.path.join(ROOT, target))
    return "", 204


@bp.route("/upload", methods=["POST"])
def upload():
    item = request.files["doc"]
    item.save(os.path.join(ROOT, item.filename))
    return "", 201


@bp.route("/upload-safe", methods=["POST"])
def upload_safe():
    item = request.files["doc"]
    item.save(os.path.join(ROOT, secure_filename(item.filename)))
    return "", 201
