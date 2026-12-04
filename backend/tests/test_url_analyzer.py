
import pytest

from app.analyzers.url_analyzer import analyze_url


def test_valid_https_url():
    result = analyze_url("https://example.com/login")

    assert result["hostname"] == "example.com"
    assert result["uses_https"] is True


def test_ip_address_detection():
    result = analyze_url("http://192.0.2.10/login")

    assert result["is_ip_address"] is True


def test_http_detection():
    result = analyze_url("http://example.com")

    assert result["uses_https"] is False


def test_invalid_scheme():
    with pytest.raises(ValueError):
        analyze_url("ftp://example.com")


def test_empty_url():
    with pytest.raises(ValueError):
        analyze_url("")


def test_embedded_credentials():
    with pytest.raises(ValueError):
        analyze_url("https://user:password@example.com")
