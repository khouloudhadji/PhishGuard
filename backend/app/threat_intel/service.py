
from app.threat_intel.normalizer import normalize_url

from app.threat_intel.providers.urlhaus import check_urlhaus
from app.threat_intel.providers.phishtank import check_phishtank
from app.threat_intel.providers.virustotal import check_virustotal


def analyze_threat_intelligence(url: str) -> dict:
    """
    Aggregate URL reputation results from multiple threat intelligence
    providers.

    The service does not visit the submitted URL.
    """

    try:
        normalized_url = normalize_url(url)
    except ValueError as exc:
        return {
            "success": False,
            "url": url,
            "verdict": "invalid",
            "risk_level": "unknown",
            "providers": [],
            "error": str(exc)
        }

    providers_results = []

    provider_functions = [
        check_urlhaus,
        check_phishtank,
        check_virustotal
    ]

    for provider_function in provider_functions:
        try:
            result = provider_function(normalized_url)

            if not isinstance(result, dict):
                result = {
                    "provider": provider_function.__name__,
                    "status": "error",
                    "malicious": None,
                    "details": "Invalid provider response."
                }

        except Exception as exc:
            result = {
                "provider": provider_function.__name__,
                "status": "error",
                "malicious": None,
                "details": str(exc)
            }

        providers_results.append(result)

    malicious_detections = [
        result for result in providers_results
        if result.get("malicious") is True
    ]

    suspicious_detections = [
        result for result in providers_results
        if result.get("status") == "found"
        and result.get("malicious") is None
    ]

    if malicious_detections:
        verdict = "malicious"
        risk_level = "high"

    elif suspicious_detections:
        verdict = "suspicious"
        risk_level = "medium"

    else:
        successful_lookups = [
            result for result in providers_results
            if result.get("status") in ("found", "not_found")
        ]

        if successful_lookups:
            verdict = "no_detection"
            risk_level = "unknown"
        else:
            verdict = "unknown"
            risk_level = "unknown"

    return {
        "success": True,
        "url": normalized_url,
        "verdict": verdict,
        "risk_level": risk_level,
        "malicious_count": len(malicious_detections),
        "suspicious_count": len(suspicious_detections),
        "providers_checked": len(providers_results),
        "providers": providers_results
    }
