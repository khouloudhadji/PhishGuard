
import pytest
import dns.resolver
import dns.exception
from app.analyzers.email_authentication import (
    get_from_domain,
    is_domain_aligned,
    evaluate_dmarc_alignment
)
from app.analyzers.email_authentication import (
    check_dmarc,
    parse_dmarc_record
)


# ============================================================
# HELPER: SIMULATE DNS TXT RECORDS
# ============================================================

class FakeDNSAnswer:
    def __init__(self, record):
        self.strings = [record.encode("utf-8")]


def mock_dns(monkeypatch, records=None, error=None):

    def fake_resolve(domain, record_type, lifetime=5):

        if error:
            raise error

        return [
            FakeDNSAnswer(record)
            for record in (records or [])
        ]

    monkeypatch.setattr(
        "app.analyzers.email_authentication.dns.resolver.resolve",
        fake_resolve
    )


# ============================================================
# TEST 1: VALID DMARC - REJECT
# ============================================================

def test_dmarc_reject_policy(monkeypatch):

    mock_dns(
        monkeypatch,
        ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]
    )

    result = check_dmarc("example.com")

    assert result["status"] == "FOUND"
    assert result["policy"] == "reject"
    assert result["tags"]["v"] == "DMARC1"


# ============================================================
# TEST 2: VALID DMARC - QUARANTINE
# ============================================================

def test_dmarc_quarantine_policy(monkeypatch):

    mock_dns(
        monkeypatch,
        ["v=DMARC1; p=quarantine"]
    )

    result = check_dmarc("example.com")

    assert result["status"] == "FOUND"
    assert result["policy"] == "quarantine"


# ============================================================
# TEST 3: VALID DMARC - NONE
# ============================================================

def test_dmarc_none_policy(monkeypatch):

    mock_dns(
        monkeypatch,
        ["v=DMARC1; p=none"]
    )

    result = check_dmarc("example.com")

    assert result["status"] == "FOUND"
    assert result["policy"] == "none"


# ============================================================
# TEST 4: NO DMARC RECORD
# ============================================================

def test_dmarc_record_not_found(monkeypatch):

    mock_dns(monkeypatch, records=[])

    result = check_dmarc("example.com")

    assert result["status"] == "NONE"
    assert result["record"] is None


# ============================================================
# TEST 5: MULTIPLE DMARC RECORDS
# ============================================================

def test_dmarc_multiple_records(monkeypatch):

    mock_dns(
        monkeypatch,
        [
            "v=DMARC1; p=reject",
            "v=DMARC1; p=quarantine"
        ]
    )

    result = check_dmarc("example.com")

    assert result["status"] == "PERMERROR"


# ============================================================
# TEST 6: INVALID DMARC POLICY
# ============================================================

def test_dmarc_invalid_policy(monkeypatch):

    mock_dns(
        monkeypatch,
        ["v=DMARC1; p=invalid"]
    )

    result = check_dmarc("example.com")

    assert result["status"] == "PERMERROR"


# ============================================================
# TEST 7: INVALID ALIGNMENT MODE
# ============================================================

def test_dmarc_invalid_alignment(monkeypatch):

    mock_dns(
        monkeypatch,
        ["v=DMARC1; p=reject; adkim=x"]
    )

    result = check_dmarc("example.com")

    assert result["status"] == "PERMERROR"


# ============================================================
# TEST 8: DNS TEMPORARY ERROR
# ============================================================

def test_dmarc_dns_timeout(monkeypatch):

    mock_dns(
        monkeypatch,
        error=dns.exception.Timeout()
    )

    result = check_dmarc("example.com")

    assert result["status"] == "TEMPERROR"


# ============================================================
# TEST 9: INVALID DMARC VERSION
# ============================================================

def test_dmarc_invalid_version(monkeypatch):

    mock_dns(
        monkeypatch,
        ["v=DMARC2; p=reject"]
    )

    result = check_dmarc("example.com")

    assert result["status"] == "PERMERROR"


# ============================================================
# TEST 10: MISSING DMARC POLICY
# ============================================================

def test_dmarc_missing_policy(monkeypatch):

    mock_dns(
        monkeypatch,
        ["v=DMARC1; rua=mailto:dmarc@example.com"]
    )

    result = check_dmarc("example.com")

    assert result["status"] == "PERMERROR"


# ============================================================
# DMARC ALIGNMENT TESTS
# ============================================================

def test_get_from_domain():
    result = get_from_domain(
        "Security Team <security@example.com>"
    )

    assert result == "example.com"


def test_get_from_domain_invalid():
    result = get_from_domain("invalid-email")

    assert result is None


def test_strict_alignment_success():
    assert is_domain_aligned(
        "example.com",
        "example.com",
        "s"
    ) is True


def test_strict_alignment_failure():
    assert is_domain_aligned(
        "example.com",
        "mail.example.com",
        "s"
    ) is False


def test_relaxed_alignment_success():
    assert is_domain_aligned(
        "example.com",
        "mail.example.com",
        "r"
    ) is True


def test_relaxed_alignment_failure():
    assert is_domain_aligned(
        "example.com",
        "attacker.net",
        "r"
    ) is False


def test_dmarc_pass_with_aligned_dkim():

    result = evaluate_dmarc_alignment(
        from_domain="example.com",

        spf_result={
            "status": "NOT_CHECKABLE",
            "domain": None
        },

        dkim_result={
            "status": "PASS",
            "signatures": [
                {
                    "domain": "example.com",
                    "selector": "selector1",
                    "status": "PASS"
                }
            ]
        },

        dmarc_result={
            "status": "FOUND",
            "policy": "reject",
            "tags": {
                "v": "DMARC1",
                "p": "reject",
                "adkim": "r",
                "aspf": "r"
            }
        }
    )

    assert result["status"] == "PASS"
    assert result["dkim_aligned"] is True


def test_dmarc_not_checkable_without_authentication_data():

    result = evaluate_dmarc_alignment(
        from_domain="example.com",

        spf_result={
            "status": "NOT_CHECKABLE",
            "domain": None
        },

        dkim_result={
            "status": "NONE",
            "signatures": []
        },

        dmarc_result={
            "status": "FOUND",
            "policy": "reject",
            "tags": {
                "v": "DMARC1",
                "p": "reject"
            }
        }
    )

    assert result["status"] == "NOT_CHECKABLE"


def test_dmarc_fail_when_both_mechanisms_fail():

    result = evaluate_dmarc_alignment(
        from_domain="example.com",

        spf_result={
            "status": "FAIL",
            "domain": "attacker.net"
        },

        dkim_result={
            "status": "FAIL",
            "signatures": [
                {
                    "domain": "attacker.net",
                    "status": "FAIL"
                }
            ]
        },

        dmarc_result={
            "status": "FOUND",
            "policy": "reject",
            "tags": {
                "v": "DMARC1",
                "p": "reject"
            }
        }
    )

    assert result["status"] == "FAIL"
    assert result["spf_aligned"] is False
    assert result["dkim_aligned"] is False
