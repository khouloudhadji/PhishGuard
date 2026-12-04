
RISK_WEIGHTS = {
    "ip_address": 20,
    "http_protocol": 10,
    "punycode": 20,
    "url_shortener": 15,
    "suspicious_keywords": 10,
    "multiple_subdomains": 10,
    "long_url": 10,
}


def calculate_risk(features: dict) -> dict:

    indicators = []

    def add_indicator(code, description):
        indicators.append({
            "code": code,
            "description": description,
            "points": RISK_WEIGHTS[code]
        })

    if features["is_ip_address"]:
        add_indicator(
            "ip_address",
            "URL uses an IP address instead of a domain."
        )

    if not features["uses_https"]:
        add_indicator(
            "http_protocol",
            "URL uses HTTP instead of HTTPS."
        )

    if features["has_punycode"]:
        add_indicator(
            "punycode",
            "Hostname contains a Punycode label."
        )

    if features["is_shortener"]:
        add_indicator(
            "url_shortener",
            "URL uses a known shortening service."
        )

    if features["detected_keywords"]:
        add_indicator(
            "suspicious_keywords",
            "Suspicious keywords detected: "
            + ", ".join(features["detected_keywords"])
        )

    if features["subdomain_count"] > 2:
        add_indicator(
            "multiple_subdomains",
            "URL contains more than two subdomain labels."
        )

    if features["is_long_url"]:
        add_indicator(
            "long_url",
            "URL length exceeds 100 characters."
        )

    score = min(
        sum(item["points"] for item in indicators),
        100
    )

    if score >= 60:
        classification = "HIGH"
    elif score >= 30:
        classification = "MEDIUM"
    else:
        classification = "LOW"

    return {
        "risk_score": score,
        "risk_level": classification,
        "indicators": indicators
    }
