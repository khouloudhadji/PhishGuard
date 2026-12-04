
from urllib.parse import urlsplit
import ipaddress

import tldextract


# Prevent tldextract from downloading a suffix list.
# This keeps the initial analysis offline.
extract_domain = tldextract.TLDExtract(
    suffix_list_urls=()
)

SUSPICIOUS_KEYWORDS = {
    "login",
    "verify",
    "verification",
    "account",
    "password",
    "secure",
    "update",
    "banking",
    "wallet",
    "signin",
    "confirm",
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
}


def extract_url_features(url: str) -> dict:
    parsed = urlsplit(url)
    hostname = parsed.hostname.lower()

    # Detect IP address
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

    # Extract domain information only for domain names
    registered_domain = None
    subdomains = []

    if not is_ip:
        domain_info = extract_domain(hostname)

        registered_domain = (
            domain_info.top_domain_under_public_suffix or None
        )

        subdomains = (
            domain_info.subdomain.split(".")
            if domain_info.subdomain
            else []
        )

    # Detect Punycode
    has_punycode = any(
        label.startswith("xn--")
        for label in hostname.split(".")
    )

    # Detect suspicious keywords
    full_url = url.lower()

    detected_keywords = [
        keyword
        for keyword in sorted(SUSPICIOUS_KEYWORDS)
        if keyword in full_url
    ]

    # Detect URL shorteners
    is_shortener = hostname in URL_SHORTENERS

    # Detect excessive URL length
    is_long_url = len(url) > 100

    return {
        "is_ip_address": is_ip,
        "uses_https": parsed.scheme.lower() == "https",
        "has_punycode": has_punycode,
        "is_shortener": is_shortener,
        "detected_keywords": detected_keywords,
        "subdomain_count": len(subdomains),
        "is_long_url": is_long_url,
        "registered_domain": registered_domain,
    }
