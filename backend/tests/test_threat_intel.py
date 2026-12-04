
from unittest.mock import patch

from app.threat_intel.service import analyze_threat_intelligence


def test_invalid_url():
    result = analyze_threat_intelligence("ftp://example.com")

    assert result["success"] is False
    assert result["verdict"] == "invalid"


@patch("app.threat_intel.service.check_virustotal")
@patch("app.threat_intel.service.check_phishtank")
@patch("app.threat_intel.service.check_urlhaus")
def test_malicious_url(mock_urlhaus, mock_phishtank, mock_vt):
    mock_urlhaus.return_value = {
        "provider": "URLhaus",
        "status": "found",
        "malicious": True
    }

    mock_phishtank.return_value = {
        "provider": "PhishTank",
        "status": "not_found",
        "malicious": None
    }

    mock_vt.return_value = {
        "provider": "VirusTotal",
        "status": "disabled",
        "malicious": None
    }

    result = analyze_threat_intelligence("https://malicious.example")

    assert result["success"] is True
    assert result["verdict"] == "malicious"
    assert result["risk_level"] == "high"
    assert result["malicious_count"] == 1


@patch("app.threat_intel.service.check_virustotal")
@patch("app.threat_intel.service.check_phishtank")
@patch("app.threat_intel.service.check_urlhaus")
def test_unverified_phishtank_entry(mock_urlhaus, mock_phishtank, mock_vt):
    mock_urlhaus.return_value = {
        "provider": "URLhaus",
        "status": "not_found",
        "malicious": None
    }

    mock_phishtank.return_value = {
        "provider": "PhishTank",
        "status": "found",
        "malicious": False,
        "verified": False,
        "valid": False
    }

    mock_vt.return_value = {
        "provider": "VirusTotal",
        "status": "disabled",
        "malicious": None
    }

    result = analyze_threat_intelligence("https://example.com")

    assert result["verdict"] == "no_detection"
    assert result["risk_level"] == "unknown"
    assert result["malicious_count"] == 0


@patch("app.threat_intel.service.check_virustotal")
@patch("app.threat_intel.service.check_phishtank")
@patch("app.threat_intel.service.check_urlhaus")
def test_all_providers_unavailable(mock_urlhaus, mock_phishtank, mock_vt):
    unavailable = {
        "status": "error",
        "malicious": None
    }

    mock_urlhaus.return_value = unavailable
    mock_phishtank.return_value = unavailable
    mock_vt.return_value = unavailable

    result = analyze_threat_intelligence("https://example.com")

    assert result["verdict"] == "unknown"
    assert result["risk_level"] == "unknown"


@patch("app.threat_intel.service.check_virustotal")
@patch("app.threat_intel.service.check_phishtank")
@patch("app.threat_intel.service.check_urlhaus")
def test_no_detection(mock_urlhaus, mock_phishtank, mock_vt):
    not_found = {
        "status": "not_found",
        "malicious": None
    }

    mock_urlhaus.return_value = not_found
    mock_phishtank.return_value = not_found
    mock_vt.return_value = not_found

    result = analyze_threat_intelligence("https://example.com")

    assert result["verdict"] == "no_detection"
    assert result["risk_level"] == "unknown"
