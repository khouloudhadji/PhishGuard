
from urllib.parse import urlsplit

from app.analyzers.url_features import extract_url_features
from app.engine.scoring import calculate_risk


def analyze_url(url: str) -> dict:
    """
    Analyze URL structure and detect suspicious characteristics.

    No network requests are performed.
    """

    # 1. Validate input
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL cannot be empty.")

    url = url.strip()

    # 2. Check control characters
    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise ValueError("URL contains control characters.")

    # 3. Reject backslashes
    if "\\" in url:
        raise ValueError("Backslashes are not allowed.")

    # 4. Check URL length
    if len(url) > 2048:
        raise ValueError("URL is too long.")

    # 5. Reject whitespace
    if any(char.isspace() for char in url):
        raise ValueError("URL cannot contain whitespace.")

    try:
        # 6. Parse URL
        parsed = urlsplit(url)

        # 7. Validate protocol
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(
                "Only HTTP and HTTPS URLs are supported."
            )

        # 8. Validate hostname
        if not parsed.netloc or not parsed.hostname:
            raise ValueError("Invalid URL: missing hostname.")

        # 9. Reject embedded credentials
        if parsed.username is not None or parsed.password is not None:
            raise ValueError(
                "URLs containing embedded credentials are not supported."
            )

        hostname = parsed.hostname.lower()

        # 10. Validate port
        try:
            port = parsed.port
        except ValueError as error:
            raise ValueError("Invalid port number.") from error

        # 11. Extract security features
        features = extract_url_features(url)

        # 12. Calculate risk score
        risk = calculate_risk(features)

        # 13. Return complete analysis
        return {
            "original_url": url,
            "scheme": parsed.scheme.lower(),
            "hostname": hostname,
            "port": port,
            "path": parsed.path,
            "query_present": bool(parsed.query),

            "is_ip_address": features["is_ip_address"],
            "uses_https": features["uses_https"],

            "features": features,
            "risk": risk
        }

    except ValueError:
        raise

    except Exception as error:
        raise ValueError("Unable to parse URL.") from error
