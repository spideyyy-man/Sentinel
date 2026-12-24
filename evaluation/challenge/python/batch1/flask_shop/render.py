from flask import Blueprint, request, render_template, render_template_string, redirect
from urllib.parse import urlparse
from jinja2 import Environment
from jinja2.sandbox import SandboxedEnvironment

bp = Blueprint("render", __name__)


def banner(text):
    return "<h1>" + text + "</h1>"


@bp.route("/hello")
def hello():
    who = request.args.get("who", "")
    return render_template_string(banner(who))


@bp.route("/hello-safe")
def hello_safe():
    who = request.args.get("who", "")
    return render_template_string("<h1>{{ who }}</h1>", who=who)


@bp.route("/mail", methods=["POST"])
def mail_preview():
    body = request.json.get("body", "")
    env = Environment()
    return env.from_string(body).render()


@bp.route("/mail-sandbox", methods=["POST"])
def mail_sandbox():
    body = request.json.get("body", "")
    env = SandboxedEnvironment(autoescape=True)
    return env.from_string(body).render()


@bp.route("/page")
def static_page():
    return render_template("page.html", title=request.args.get("t"))


@bp.route("/go")
def go():
    nxt = request.args.get("next", "/")
    return redirect(nxt)


def local_only(target):
    parts = urlparse(target)
    if parts.scheme or parts.netloc or not target.startswith("/"):
        return "/"
    return target


@bp.route("/go-local")
def go_local():
    return redirect(local_only(request.args.get("next", "/")))
