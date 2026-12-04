
import os
import base64
import requests


VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3/urls/"
REQUEST_TIMEOUT = 15


def encode_url_id(url: str) -> str:
    """
    Encode a URL using VirusTotal's URL identifier format.
    """
    encoded = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("utf-8")

    return encoded.rstrip("=")


def check_virustotal(url: str) -> dict:
    """
    Retrieve an existing URL report from VirusTotal.

    This function only looks up an existing report.
    It does not submit or visit the URL.
    """

    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    enabled = os.getenv(
        "VIRUSTOTAL_ENABLED", "false"
    ).lower() == "true"

    if not enabled:
        return {
            "provider": "VirusTotal",
            "status": "disabled",
            "malicious": None,
            "details": "VirusTotal integration is disabled."
        }

    if not api_key:
        return {
            "provider": "VirusTotal",
            "status": "not_configured",
            "malicious": None,
            "details": "VirusTotal API key is not configured."
        }

    url_id = encode_url_id(url)

    headers = {
        "x-apikey": api_key,
        "Accept": "application/json"
    }

    try:
        response = requests.get(
            VIRUSTOTAL_API_URL + url_id,
            headers=headers,
            timeout=REQUEST_TIMEOUT
        )

        if response.status_code == 404:
            return {
                "provider": "VirusTotal",
                "status": "not_found",
                "malicious": None,
                "details": "No existing VirusTotal report found."
            }

        if response.status_code == 429:
            return {
                "provider": "VirusTotal",
                "status": "rate_limited",
                "malicious": None,
                "details": "VirusTotal API rate limit reached."
            }

        response.raise_for_status()
        result = response.json()

        attributes = result.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        malicious_count = stats.get("malicious", 0)
        suspicious_count = stats.get("suspicious", 0)

        return {
            "provider": "VirusTotal",
            "status": "found",
            "malicious": malicious_count > 0,
            "malicious_count": malicious_count,
            "suspicious_count": suspicious_count,
            "harmless_count": stats.get("harmless", 0),
            "undetected_count": stats.get("undetected", 0),
            "reputation": attributes.get("reputation"),
            "details": "Existing VirusTotal report retrieved."
        }

    except requests.Timeout:
        return {
            "provider": "VirusTotal",
            "status": "timeout",
            "malicious": None,
            "details": "VirusTotal request timed out."
        }

    except requests.RequestException as exc:
        return {
            "provider": "VirusTotal",
            "status": "error",
            "malicious": None,
            "details": str(exc)
        }

    except ValueError:
        return {
            "provider": "VirusTotal",
            "status": "error",
            "malicious": None,
            "details": "Invalid JSON response from VirusTotal."
        }
