
import os
import requests


URLHAUS_API_URL = "https://urlhaus-api.abuse.ch/v1/url/"
REQUEST_TIMEOUT = 10


def check_urlhaus(url: str) -> dict:
    """
    Check a URL against the URLhaus database.

    This function queries URLhaus's API. It does not visit
    the submitted URL.
    """
    api_key = os.getenv("URLHAUS_AUTH_KEY")

    if not api_key:
        return {
            "provider": "URLhaus",
            "status": "not_configured",
            "malicious": None,
            "details": "URLhaus API key is not configured."
        }

    headers = {
        "Auth-Key": api_key,
        "User-Agent": "PhishGuard/1.0"
    }

    data = {"url": url}

    try:
        response = requests.post(
            URLHAUS_API_URL,
            headers=headers,
            data=data,
            timeout=REQUEST_TIMEOUT
        )

        if response.status_code == 429:
            return {
                "provider": "URLhaus",
                "status": "rate_limited",
                "malicious": None,
                "details": "URLhaus rate limit reached."
            }

        response.raise_for_status()
        result = response.json()

        query_status = result.get("query_status")

        if query_status == "ok":
            return {
                "provider": "URLhaus",
                "status": "found",
                "malicious": True,
                "threat": result.get("threat"),
                "url_status": result.get("url_status"),
                "tags": result.get("tags", []),
                "date_added": result.get("date_added"),
                "details": "URL found in the URLhaus database."
            }

        if query_status == "no_results":
            return {
                "provider": "URLhaus",
                "status": "not_found",
                "malicious": None,
                "details": "URL not found in the URLhaus database."
            }

        return {
            "provider": "URLhaus",
            "status": "unknown",
            "malicious": None,
            "details": f"Unexpected URLhaus response: {query_status}"
        }

    except requests.Timeout:
        return {
            "provider": "URLhaus",
            "status": "timeout",
            "malicious": None,
            "details": "URLhaus request timed out."
        }

    except requests.RequestException as exc:
        return {
            "provider": "URLhaus",
            "status": "error",
            "malicious": None,
            "details": str(exc)
        }

    except ValueError:
        return {
            "provider": "URLhaus",
            "status": "error",
            "malicious": None,
            "details": "Invalid JSON response from URLhaus."
        }
