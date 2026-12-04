
import base64

import dkim
import pytest

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

from app.analyzers.email_authentication import check_dkim


@pytest.fixture
def dkim_test_data():

    # 1. Generate RSA private/public keys
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    private_key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )

    # Export public key in RSA PKCS#1 DER format
    public_key_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.PKCS1
    )

    # 2. Build simulated DNS TXT record
    public_key_b64 = base64.b64encode(public_key_bytes)

    dns_record = b"v=DKIM1; k=rsa; p=" + public_key_b64

    # 3. Simulate DNS lookup
    def fake_dns_lookup(name, timeout=5):
        return dns_record

    # 4. Create original email
    email = (
        b"From: sender@example.com\r\n"
        b"To: recipient@example.net\r\n"
        b"Subject: DKIM test\r\n"
        b"Date: Tue, 01 Dec 2026 10:00:00 +0000\r\n"
        b"\r\n"
        b"This is a DKIM test email.\r\n"
    )

    # 5. Generate DKIM signature
    dkim_signature = dkim.sign(
        email,
        b"test",
        b"example.com",
        private_key_bytes,
        include_headers=[
            b"from",
            b"to",
            b"subject",
            b"date"
        ]
    )

    # IMPORTANT:
    # dkim.sign() returns only the DKIM-Signature header.
    # We must prepend it to the original email.
    signed_email = dkim_signature + email

    return signed_email, fake_dns_lookup


# ============================================================
# TEST 1: VALID DKIM SIGNATURE
# ============================================================

def test_dkim_signature_passes(dkim_test_data):

    signed_email, fake_dns_lookup = dkim_test_data

    result = check_dkim(
        signed_email,
        dnsfunc=fake_dns_lookup
    )

    assert result["status"] == "PASS"


# ============================================================
# TEST 2: MODIFIED EMAIL BODY
# ============================================================

def test_dkim_signature_fails_after_modification(dkim_test_data):

    signed_email, fake_dns_lookup = dkim_test_data

    modified_email = signed_email.replace(
        b"This is a DKIM test email.",
        b"This email has been modified."
    )

    result = check_dkim(
        modified_email,
        dnsfunc=fake_dns_lookup
    )

    assert result["status"] == "FAIL"


# ============================================================
# TEST 3: EMAIL WITHOUT DKIM SIGNATURE
# ============================================================

def test_email_without_dkim_signature():

    email = (
        b"From: sender@example.com\r\n"
        b"To: recipient@example.net\r\n"
        b"Subject: No DKIM test\r\n"
        b"\r\n"
        b"This email has no DKIM signature.\r\n"
    )

    result = check_dkim(email)

    assert result["status"] == "NONE"


# ============================================================
# TEST 4: EMPTY EMAIL
# ============================================================

def test_empty_email():

    result = check_dkim(b"")

    assert result["status"] == "NOT_CHECKABLE"


from app.analyzers.email_authentication import (
    extract_dkim_signature_fields
)


def test_extract_dkim_domain_and_selector():
    signature = (
        "v=1; a=rsa-sha256; "
        "d=example.com; s=selector1; "
        "bh=abc123; b=signature"
    )

    result = extract_dkim_signature_fields(signature)

    assert result["domain"] == "example.com"
    assert result["selector"] == "selector1"


def test_extract_dkim_missing_fields():
    signature = "v=1; a=rsa-sha256; bh=abc123"

    result = extract_dkim_signature_fields(signature)

    assert result["domain"] is None
    assert result["selector"] is None
