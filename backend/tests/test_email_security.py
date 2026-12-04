
from app.analyzers.email_security import (
    analyze_email_headers,
    analyze_email_authentication,
)


# EMAIL HEADER TESTS

def test_reply_to_mismatch():
    headers = {
        "from": "security@company.com",
        "reply_to": "attacker@example.net"
    }

    result = analyze_email_headers(headers)

    assert result["suspicious"] is True
    assert result["sender"] == "security@company.com"
    assert result["reply_to"] == "attacker@example.net"


def test_matching_sender_and_reply_to():
    headers = {
        "from": "security@company.com",
        "reply_to": "security@company.com"
    }

    result = analyze_email_headers(headers)

    assert result["suspicious"] is False
    assert result["indicators"] == []


def test_missing_sender():
    headers = {
        "from": "",
        "reply_to": ""
    }

    result = analyze_email_headers(headers)

    assert result["suspicious"] is True
    assert result["indicators"][0]["code"] == "missing_sender"


# EMAIL AUTHENTICATION SCORING TESTS

def test_dmarc_failure():
    authentication = {
        "spf": {"status": "FAIL"},
        "dkim": {"status": "FAIL"},
        "dmarc": {
            "policy": {"status": "FOUND"},
            "alignment": {"status": "FAIL"}
        }
    }

    result = analyze_email_authentication(authentication)

    assert result["risk_score"] == 15
    assert result["suspicious"] is True
    assert result["indicators"][0]["code"] == "dmarc_fail"


def test_spf_failure_without_dmarc_policy():
    authentication = {
        "spf": {"status": "FAIL"},
        "dkim": {"status": "PASS"},
        "dmarc": {
            "policy": {"status": "NOT_FOUND"},
            "alignment": {"status": "NOT_CHECKABLE"}
        }
    }

    result = analyze_email_authentication(authentication)

    assert result["risk_score"] == 8
    assert "spf_fail" in [
        item["code"] for item in result["indicators"]
    ]


def test_dkim_failure_without_dmarc_policy():
    authentication = {
        "spf": {"status": "PASS"},
        "dkim": {"status": "FAIL"},
        "dmarc": {
            "policy": {"status": "NOT_FOUND"},
            "alignment": {"status": "NOT_CHECKABLE"}
        }
    }

    result = analyze_email_authentication(authentication)

    assert result["risk_score"] == 8
    assert "dkim_fail" in [
        item["code"] for item in result["indicators"]
    ]


def test_spf_and_dkim_failure_without_dmarc_policy():
    authentication = {
        "spf": {"status": "FAIL"},
        "dkim": {"status": "FAIL"},
        "dmarc": {
            "policy": {"status": "NOT_FOUND"},
            "alignment": {"status": "NOT_CHECKABLE"}
        }
    }

    result = analyze_email_authentication(authentication)

    assert result["risk_score"] == 16
    assert len(result["indicators"]) == 2


def test_all_authentication_checks_pass():
    authentication = {
        "spf": {"status": "PASS"},
        "dkim": {"status": "PASS"},
        "dmarc": {
            "policy": {"status": "FOUND"},
            "alignment": {"status": "PASS"}
        }
    }

    result = analyze_email_authentication(authentication)

    assert result["risk_score"] == 0
    assert result["suspicious"] is False
    assert result["indicators"] == []
