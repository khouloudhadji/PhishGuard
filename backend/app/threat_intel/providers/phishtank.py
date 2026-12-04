
import os
import requests
from urllib.parse import quote


PHISHTANK_API_URL = "https://checkurl.phishtank.com/checkurl/"
REQUEST_TIMEOUT = 10


def check_phishtank(url: str) -> dict:
    """Check a URL against the PhishTank database."""

    app_key = os.getenv("PHISHTANK_APP_KEY")

    headers = {
        "User-Agent": "phishtank/PhishGuard",
        "Accept": "application/json"
    }

    data = {
        "url": quote(url, safe=""),
        "format": "json"
    }

    if app_key:
        data["app_key"] = app_key

    try:
        response = requests.post(
            PHISHTANK_API_URL,
            headers=headers,
            data=data,
            timeout=REQUEST_TIMEOUT
        )

        if response.status_code == 403:
            return {
                "provider": "PhishTank",
                "status": "forbidden",
                "malicious": None,
                "details": "PhishTank denied the request (HTTP 403)."
            }

        if response.status_code == 509:
            return {
                "provider": "PhishTank",
                "status": "rate_limited",
                "malicious": None,
                "details": "PhishTank rate limit exceeded."
            }

        response.raise_for_status()
        result = response.json()
        results = result.get("results", {})

        if not isinstance(results, dict):
            raise ValueError("Unexpected response format.")

        if not results.get("in_database", False):
            return {
                "provider": "PhishTank",
                "status": "not_found",
                "malicious": None,
                "details": "URL not found in PhishTank database."
            }

        verified = results.get("verified") in ("y", True, "true")
        valid = results.get("valid") in ("y", True, "true")

        return {
            "provider": "PhishTank",
            "status": "found",
            "malicious": verified and valid,
            "phish_id": results.get("phish_id"),
            "verified": verified,
            "valid": valid,
            "detail_page": results.get("phish_detail_page"),
            "verified_at": results.get("verified_at"),
            "details": "URL found in PhishTank database."
        }

    except requests.Timeout:
        return {
            "provider": "PhishTank",
            "status": "timeout",
            "malicious": None,
            "details": "PhishTank request timed out."
        }

    except requests.RequestException as exc:
        return {
            "provider": "PhishTank",
            "status": "error",
            "malicious": None,
            "details": str(exc)
        }

    except ValueError as exc:
        return {
            "provider": "PhishTank",
            "status": "error",
            "malicious": None,
            "details": str(exc)
        }
