
from flask import Blueprint, request, jsonify

from app.threat_intel.service import analyze_threat_intelligence


threat_intel_bp = Blueprint(
    "threat_intel",
    __name__,
    url_prefix="/api"
)


@threat_intel_bp.route(
    "/analyze/threat-intel",
    methods=["POST"]
)
def analyze_threat_intel():
    """
    Analyze a URL using external threat intelligence providers.
    """

    if not request.is_json:
        return jsonify({
            "success": False,
            "error": "Content-Type must be application/json."
        }), 415

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "error": "Invalid JSON request body."
        }), 400

    url = data.get("url")

    if not isinstance(url, str) or not url.strip():
        return jsonify({
            "success": False,
            "error": "A valid URL field is required."
        }), 400

    result = analyze_threat_intelligence(url)

    if not result.get("success"):
        return jsonify(result), 400

    return jsonify(result), 200
