
from app.analyzers.url_features import extract_url_features
from app.engine.scoring import calculate_risk


def test_suspicious_keywords():
    features = extract_url_features(
        "https://example.com/login/verify"
    )

    assert "login" in features["detected_keywords"]
    assert "verify" in features["detected_keywords"]


def test_punycode_detection():
    features = extract_url_features(
        "https://xn--e1afmkfd.example/login"
    )

    assert features["has_punycode"] is True


def test_shortener_detection():
    features = extract_url_features(
        "https://bit.ly/abc123"
    )

    assert features["is_shortener"] is True


def test_long_url_detection():
    url = "https://example.com/" + ("a" * 110)

    features = extract_url_features(url)

    assert features["is_long_url"] is True


def test_risk_scoring():
    features = {
        "is_ip_address": True,
        "uses_https": False,
        "has_punycode": False,
        "is_shortener": False,
        "detected_keywords": [],
        "subdomain_count": 0,
        "is_long_url": False,
        "registered_domain": "192.0.2.10"
    }

    result = calculate_risk(features)

    assert result["risk_score"] == 30
    assert result["risk_level"] == "MEDIUM"
def test_ip_address_has_no_registered_domain():
    features = extract_url_features(
        "http://192.0.2.10/login"
    )

    assert features["is_ip_address"] is True
    assert features["registered_domain"] is None
    assert features["subdomain_count"] == 0