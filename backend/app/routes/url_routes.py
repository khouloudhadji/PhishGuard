
from flask import Blueprint, request, jsonify

from app.analyzers.url_analyzer import analyze_url
from app.database import save_scan

url_bp = Blueprint("url", __name__)


@url_bp.post("/api/analyze/url")
def analyze_url_endpoint():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "status": "error",
            "message": "A JSON object is required."
        }), 400

    url = data.get("url")

    if not isinstance(url, str):
        return jsonify({
            "status": "error",
            "message": "The URL must be a string."
        }), 400

    try:
        result = analyze_url(url)

        # Save successful analysis in SQLite
        save_scan(
            scan_type="URL",
            target=result["original_url"],
            result=result
        )

        return jsonify({
            "status": "success",
            "analysis": result
        }), 200

    except ValueError as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 400
