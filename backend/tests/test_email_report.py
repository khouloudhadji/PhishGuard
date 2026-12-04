
from app.analyzers.email_report import analyze_email


def test_complete_email_analysis(monkeypatch):

    # Mock SPF
    monkeypatch.setattr(
        "app.analyzers.email_report.check_spf",
        lambda domain: {
            "status": "NONE",
            "domain": domain,
            "record": None,
            "message": "No SPF record found."
        }
    )

    # Mock DKIM
    monkeypatch.setattr(
        "app.analyzers.email_report.check_dkim",
        lambda content: {
            "status": "NONE",
            "signatures": [],
            "message": "No DKIM signature found."
        }
    )

    # Mock DMARC policy
    monkeypatch.setattr(
        "app.analyzers.email_report.check_dmarc",
        lambda domain: {
            "status": "FOUND",
            "domain": domain,
            "record": "v=DMARC1; p=reject",
            "policy": "reject",
            "tags": {
                "v": "DMARC1",
                "p": "reject"
            },
            "message": "Valid DMARC policy found."
        }
    )

    # Mock DMARC alignment
    monkeypatch.setattr(
        "app.analyzers.email_report.evaluate_dmarc_alignment",
        lambda **kwargs: {
            "status": "FAIL",
            "from_domain": "company.com",
            "spf_aligned": False,
            "dkim_aligned": False,
            "policy": "reject",
            "message": "DMARC alignment failed."
        }
    )

    raw_email = b"""From: security@company.com
To: user@example.com
Reply-To: attacker@example.net
Subject: Account verification
Content-Type: text/plain; charset="utf-8"

Please verify your account:
http://192.0.2.10/login
"""

    result = analyze_email(raw_email)

    assert result["email"]["subject"] == "Account verification"

    assert result["header_analysis"]["suspicious"] is True

    assert len(result["url_analysis"]) == 1

    # Authentication risk
    assert result["authentication"]["risk_analysis"]["risk_score"] == 15

    # Individual scores
    assert result["risk"]["url_score"] == 40
    assert result["risk"]["header_score"] == 20
    assert result["risk"]["authentication_score"] == 15

    # Global risk
    assert result["risk"]["risk_score"] == 75
    assert result["risk"]["risk_level"] == "HIGH"
