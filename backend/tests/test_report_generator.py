
import json

from app.reports.report_generator import build_security_report
from app.reports.pdf_exporter import generate_pdf_report


def sample_analysis():
    return {
        "email": {
            "from": "sender@example.com",
            "to": "user@example.com",
            "subject": "Security notification",
            "reply_to": "different@example.com",
        },

        "header_analysis": {
            "indicators": [
                {
                    "code": "reply_to_mismatch",
                    "description": "Reply-To differs from sender.",
                    "points": 20,
                }
            ]
        },

        "url_analysis": [],

        "authentication": {
            "spf": {"status": "PASS"},
            "dkim": {"status": "PASS"},
            "dmarc": {
                "policy": {"status": "FOUND"},
                "alignment": {"status": "PASS"},
            },
            "risk_analysis": {
                "indicators": []
            },
        },

        "risk": {
            "risk_score": 20,
            "risk_level": "LOW",
            "url_score": 0,
            "header_score": 20,
            "authentication_score": 0,
        },
    }


def test_security_report_generation():
    analysis = sample_analysis()

    report = build_security_report(analysis)

    assert report["scan_type"] == "EMAIL"
    assert report["summary"]["risk_score"] == 20
    assert report["summary"]["risk_level"] == "LOW"
    assert report["summary"]["verdict"] == "LOW_RISK"
    assert report["summary"]["total_indicators"] == 1

    assert len(report["report_id"]) > 0
    assert report["email"]["sender"] == "sender@example.com"

    assert "recommendations" in report
    assert len(report["recommendations"]) > 0


def test_json_serialization():
    analysis = sample_analysis()

    report = build_security_report(analysis)

    json_output = json.dumps(report)

    assert isinstance(json_output, str)

    parsed_report = json.loads(json_output)

    assert parsed_report["summary"]["risk_score"] == 20


def test_pdf_generation():
    analysis = sample_analysis()

    report = build_security_report(analysis)

    pdf = generate_pdf_report(report)

    assert isinstance(pdf, bytes)
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 100
