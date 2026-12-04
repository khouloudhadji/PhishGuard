
from flask import Blueprint, jsonify

from app.database import get_all_scans, delete_scan

history_bp = Blueprint("history", __name__)


@history_bp.get("/api/history")
def get_history():
    try:
        scans = get_all_scans()
        return jsonify({
            "status": "success",
            "total": len(scans),
            "history": scans
        }), 200
    except Exception:
        return jsonify({
            "status": "error",
            "message": "Unable to retrieve scan history."
        }), 500


@history_bp.delete("/api/history/<int:scan_id>")
def remove_history_item(scan_id):
    try:
        deleted = delete_scan(scan_id)

        if not deleted:
            return jsonify({
                "status": "error",
                "message": "Scan not found."
            }), 404

        return jsonify({
            "status": "success",
            "message": "Scan deleted successfully."
        }), 200

    except Exception:
        return jsonify({
            "status": "error",
            "message": "Unable to delete scan."
        }), 500
