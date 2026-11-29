from flask import Blueprint, abort, jsonify, render_template, request
from services.xml_importer import parse_catalog_xml

portal_bp = Blueprint("portal", __name__)


@portal_bp.route("/portal/profile")
def render_profile():
    bio = request.args.get("bio", "")
    website = request.args.get("website", "https://example.com")
    if not website.startswith(("https://", "http://")):
        return "Invalid website URL", 400
    return render_template("profile.html", bio=bio, website=website)


@portal_bp.route("/portal/import-xml", methods=["POST"])
def import_catalog():
    xml_payload = request.data
    summary = parse_catalog_xml(xml_payload)
    return jsonify(summary)
