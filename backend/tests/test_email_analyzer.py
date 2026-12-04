
from app.analyzers.email_analyzer import parse_email
from email import policy
from email.parser import BytesParser

from app.analyzers.email_analyzer import extract_email_urls
from app.analyzers.email_analyzer import analyze_email_urls
def test_parse_email_headers():
    raw_email = b"""From: security@example.com
To: user@example.com
Subject: Account verification
Date: Tue, 24 Nov 2026 10:00:00 +0000
Reply-To: attacker@example.net

Please verify your account.
"""

    result = parse_email(raw_email)

    assert result["from"] == "security@example.com"
    assert result["to"] == "user@example.com"
    assert result["subject"] == "Account verification"
    assert result["reply_to"] == "attacker@example.net"

def test_extract_urls_from_email():
    raw_email = b"""From: sender@example.com
To: user@example.com
Subject: Security alert
Content-Type: text/plain; charset="utf-8"

Please verify your account:
https://example.com/login
https://example.net/verify
"""

    message = BytesParser(
        policy=policy.default
    ).parsebytes(raw_email)

    urls = extract_email_urls(message)

    assert len(urls) == 2
    assert "https://example.com/login" in urls
    assert "https://example.net/verify" in urls



def test_analyze_email_urls():
    raw_email = b"""From: sender@example.com
To: user@example.com
Subject: Security alert
Content-Type: text/plain; charset="utf-8"

Please verify your account:
https://example.com/login
http://192.0.2.10/verify
"""

    message = BytesParser(
        policy=policy.default
    ).parsebytes(raw_email)

    results = analyze_email_urls(message)

    assert len(results) == 2
    assert all(item["status"] == "analyzed" for item in results)
    assert results[0]["analysis"]["risk"]["risk_level"] == "LOW"
    assert results[1]["analysis"]["risk"]["risk_level"] == "MEDIUM"

def test_analyze_email_urls():
    raw_email = b"""From: sender@example.com
To: user@example.com
Subject: Security alert
Content-Type: text/plain; charset="utf-8"

Please verify your account:
https://example.com/login
http://192.0.2.10/verify
"""

    message = BytesParser(
        policy=policy.default
    ).parsebytes(raw_email)

    results = analyze_email_urls(message)

    assert len(results) == 2

    assert all(
        item["status"] == "analyzed"
        for item in results
    )

    assert results[0]["analysis"]["risk"]["risk_level"] == "LOW"
    assert results[1]["analysis"]["risk"]["risk_level"] == "MEDIUM"
