
from email import policy
from email.parser import BytesParser

from app.analyzers.email_analyzer import (
    parse_email,
    analyze_email_urls
)

from app.analyzers.email_security import (
    analyze_email_headers,
    analyze_email_authentication
)

from app.analyzers.email_authentication import (
    check_spf,
    check_dkim,
    check_dmarc,
    get_from_domain,
    evaluate_dmarc_alignment
)


def classify_risk(score: int) -> str:
    """Classify the global email risk level."""

    if score >= 60:
        return "HIGH"
    elif score >= 30:
        return "MEDIUM"

    return "LOW"


def analyze_email(email_content: bytes) -> dict:
    """
    Perform a complete phishing analysis on an email.

    Analysis includes:
    - Email header analysis
    - URL extraction and analysis
    - SPF policy lookup
    - DKIM signature verification
    - DMARC policy lookup
    - SPF/DKIM domain alignment
    - Authentication risk scoring
    - Global risk calculation

    Note:
    SPF authentication requires a trusted sender IP
    and SMTP MAIL FROM address. These values are not
    reliably available in a standard uploaded .eml file.
    """

    # --------------------------------------------------------
    # 1. Validate email content
    # --------------------------------------------------------

    if not isinstance(email_content, bytes):
        raise TypeError("Email content must be bytes.")

    if not email_content:
        raise ValueError("Email content cannot be empty.")

    # --------------------------------------------------------
    # 2. Extract email headers
    # --------------------------------------------------------

    headers = parse_email(email_content)

    # --------------------------------------------------------
    # 3. Analyze email headers
    # --------------------------------------------------------

    header_analysis = analyze_email_headers(headers)

    # --------------------------------------------------------
    # 4. Extract sender domain
    # --------------------------------------------------------

    sender_domain = get_from_domain(
        headers.get("from") or ""
    )

    # --------------------------------------------------------
    # 5. SPF policy lookup / authentication
    # --------------------------------------------------------

    spf_analysis = check_spf(sender_domain)

    # --------------------------------------------------------
    # 6. DKIM signature verification
    # --------------------------------------------------------

    dkim_analysis = check_dkim(email_content)

    # --------------------------------------------------------
    # 7. Retrieve DMARC policy
    # --------------------------------------------------------

    dmarc_policy_analysis = check_dmarc(
        sender_domain
    )

    # --------------------------------------------------------
    # 8. Evaluate DMARC alignment
    # --------------------------------------------------------

    dmarc_alignment_analysis = evaluate_dmarc_alignment(
        from_domain=sender_domain,
        spf_result=spf_analysis,
        dkim_result=dkim_analysis,
        dmarc_result=dmarc_policy_analysis
    )

    # --------------------------------------------------------
    # 9. Build authentication report
    # --------------------------------------------------------

    authentication = {
        "spf": spf_analysis,
        "dkim": dkim_analysis,
        "dmarc": {
            "policy": dmarc_policy_analysis,
            "alignment": dmarc_alignment_analysis
        }
    }

    # --------------------------------------------------------
    # 10. Calculate authentication risk
    # --------------------------------------------------------

    authentication_risk = analyze_email_authentication(
        authentication
    )

    authentication_score = authentication_risk["risk_score"]

    # --------------------------------------------------------
    # 11. Parse original email
    # --------------------------------------------------------

    message = BytesParser(
        policy=policy.default
    ).parsebytes(email_content)

    # --------------------------------------------------------
    # 12. Extract and analyze URLs
    # --------------------------------------------------------

    url_results = analyze_email_urls(message)

    # --------------------------------------------------------
    # 13. Calculate maximum URL risk score
    # --------------------------------------------------------

    url_scores = [
        item["analysis"]["risk"]["risk_score"]
        for item in url_results
        if item["status"] == "analyzed"
    ]

    max_url_score = max(url_scores, default=0)

    # --------------------------------------------------------
    # 14. Calculate header risk score
    # --------------------------------------------------------

    header_score = sum(
        item["points"]
        for item in header_analysis["indicators"]
    )

    # --------------------------------------------------------
    # 15. Calculate global risk score
    # --------------------------------------------------------

    total_score = min(
        max_url_score + header_score + authentication_score,
        100
    )

    risk_level = classify_risk(total_score)

    # --------------------------------------------------------
    # 16. Build final analysis report
    # --------------------------------------------------------

    return {
        "email": headers,

        "header_analysis": header_analysis,

        "url_analysis": url_results,

        "authentication": {
            **authentication,
            "risk_analysis": authentication_risk
        },

        "risk": {
            "risk_score": total_score,
            "risk_level": risk_level,
            "url_score": max_url_score,
            "header_score": header_score,
            "authentication_score": authentication_score
        }
    }
