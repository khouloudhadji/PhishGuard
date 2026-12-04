
from datetime import datetime, timezone
from uuid import uuid4


def get_recommendations(indicators):
    """Generate recommendations based on detected indicators."""

    recommendations = []

    recommendation_map = {
        "reply_to_mismatch":
            "Investigate the Reply-To address before responding to the email.",

        "missing_sender":
            "Verify the sender identity and email origin.",

        "dmarc_fail":
            "Investigate DMARC alignment failure and verify the sending domain configuration.",

        "spf_fail":
            "Review the SPF record and authorized sending servers.",

        "dkim_fail":
            "Investigate the DKIM signature and signing domain.",

        "suspicious_keyword":
            "Review the email content for suspicious language or social engineering techniques.",

        "url_shortener":
            "Inspect shortened URLs carefully before opening them.",

        "ip_address_url":
            "Treat URLs containing direct IP addresses with caution.",

        "punycode":
            "Check the domain for possible internationalized domain name spoofing.",
    }

    for indicator in indicators:
        code = indicator.get("code")

        recommendation = recommendation_map.get(code)

        if recommendation and recommendation not in recommendations:
            recommendations.append(recommendation)

    if not recommendations:
        recommendations.append(
            "No specific recommendation was generated. "
            "Continue applying standard email security practices."
        )

    return recommendations


def collect_indicators(analysis):
    """Collect indicators from headers, authentication and URLs."""

    indicators = []

    # Email header indicators
    header_analysis = analysis.get("header_analysis") or {}

    for item in header_analysis.get("indicators", []):
        indicators.append({
            "source": "EMAIL_HEADERS",
            "code": item.get("code"),
            "description": item.get("description"),
            "points": item.get("points", 0),
        })

    # Authentication indicators
    authentication = analysis.get("authentication") or {}
    authentication_risk = authentication.get("risk_analysis") or {}

    for item in authentication_risk.get("indicators", []):
        indicators.append({
            "source": "EMAIL_AUTHENTICATION",
            "code": item.get("code"),
            "description": item.get("description"),
            "points": item.get("points", 0),
        })

    # URL indicators
    for url_item in analysis.get("url_analysis", []):
        if url_item.get("status") != "analyzed":
            continue

        url_analysis = url_item.get("analysis") or {}
        risk = url_analysis.get("risk") or {}

        for item in risk.get("indicators", []):
            indicators.append({
                "source": "URL_ANALYSIS",
                "code": item.get("code"),
                "description": item.get("description"),
                "points": item.get("points", 0),
            })

    return indicators


def build_security_report(analysis, scan_type="EMAIL", target=None):
    """Build a structured security report."""

    risk = analysis.get("risk") or {}
    email = analysis.get("email") or {}
    authentication = analysis.get("authentication") or {}

    indicators = collect_indicators(analysis)

    score = risk.get("risk_score", 0)
    risk_level = risk.get("risk_level", "UNKNOWN")

    verdict_map = {
        "HIGH": "SUSPICIOUS",
        "MEDIUM": "REVIEW_REQUIRED",
        "LOW": "LOW_RISK",
    }

    report = {
        "report_id": str(uuid4()),

        "generated_at": datetime.now(timezone.utc).isoformat(),

        "scan_type": scan_type,

        "target": target,

        "summary": {
            "risk_score": score,
            "risk_level": risk_level,
            "total_indicators": len(indicators),
            "verdict": verdict_map.get(risk_level, "UNKNOWN"),
        },

        "email": {
            "sender": email.get("from"),
            "recipient": email.get("to"),
            "subject": email.get("subject"),
            "reply_to": email.get("reply_to"),
        },

        "scores": {
            "url_score": risk.get("url_score", 0),
            "header_score": risk.get("header_score", 0),
            "authentication_score": risk.get(
                "authentication_score", 0
            ),
        },

        "authentication": {
            "spf": (authentication.get("spf") or {}).get("status"),

            "dkim": (authentication.get("dkim") or {}).get("status"),

            "dmarc_policy": (
                (authentication.get("dmarc") or {})
                .get("policy", {})
                .get("status")
            ),

            "dmarc_alignment": (
                (authentication.get("dmarc") or {})
                .get("alignment", {})
                .get("status")
            ),
        },

        "indicators": indicators,

        "recommendations": get_recommendations(indicators),

        "disclaimer": (
            "This report contains automated heuristic analysis. "
            "A risk score is not proof of malicious activity. "
            "Further investigation may be required."
        ),
    }

    return report
