
import json
from io import BytesIO

from flask import Blueprint, request, jsonify, Response, send_file
from werkzeug.utils import secure_filename

from app.analyzers.email_report import analyze_email
from app.database import save_scan

from app.reports.report_generator import build_security_report
from app.reports.pdf_exporter import generate_pdf_report


email_bp = Blueprint("email", __name__)


def get_email_file():
    """Validate and read an uploaded .eml file."""

    if "file" not in request.files:
        return None, None, (jsonify({
            "status": "error",
            "message": "No email file provided."
        }), 400)

    email_file = request.files["file"]

    if not email_file.filename:
        return None, None, (jsonify({
            "status": "error",
            "message": "No file selected."
        }), 400)

    if not email_file.filename.lower().endswith(".eml"):
        return None, None, (jsonify({
            "status": "error",
            "message": "Only .eml files are supported."
        }), 400)

    email_content = email_file.read()

    if not email_content:
        return None, None, (jsonify({
            "status": "error",
            "message": "The email file is empty."
        }), 400)

    filename = secure_filename(email_file.filename)

    return email_content, filename, None


@email_bp.post("/api/analyze/email")
def analyze_email_endpoint():
    """Analyze an email and save the result in the database."""

    email_content, filename, error = get_email_file()

    if error:
        return error

    try:
        result = analyze_email(email_content)

        save_scan(
            scan_type="EMAIL",
            target=filename,
            result=result
        )

        return jsonify({
            "status": "success",
            "analysis": result
        }), 200

    except (ValueError, TypeError) as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 400


@email_bp.post("/api/reports/email/json")
def download_email_json_report():
    """Analyze an email and download its security report as JSON."""

    email_content, filename, error = get_email_file()

    if error:
        return error

    try:
        analysis = analyze_email(email_content)

        report = build_security_report(
            analysis=analysis,
            scan_type="EMAIL",
            target=filename
        )

        json_content = json.dumps(
            report,
            indent=4,
            ensure_ascii=False
        )

        return Response(
            json_content,
            mimetype="application/json",
            headers={
                "Content-Disposition":
                    f'attachment; filename="PhishGuard_{filename}_report.json"'
            }
        )

    except (ValueError, TypeError) as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 400


@email_bp.post("/api/reports/email/pdf")
def download_email_pdf_report():
    """Analyze an email and download its security report as PDF."""

    email_content, filename, error = get_email_file()

    if error:
        return error

    try:
        analysis = analyze_email(email_content)

        report = build_security_report(
            analysis=analysis,
            scan_type="EMAIL",
            target=filename
        )

        pdf_content = generate_pdf_report(report)

        return send_file(
            BytesIO(pdf_content),
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"PhishGuard_{filename}_report.pdf"
        )

    except (ValueError, TypeError) as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 400

    except Exception:
        return jsonify({
            "status": "error",
            "message": "PDF report generation failed."
        }), 500
