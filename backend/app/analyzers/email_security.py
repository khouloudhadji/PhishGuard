
from email.utils import parseaddr


# ============================================================
# EMAIL HEADER RISK SCORING
# ============================================================

EMAIL_RISK_WEIGHTS = {
    "missing_sender": 15,
    "reply_to_mismatch": 20,
}


def analyze_email_headers(headers: dict) -> dict:
    """
    Analyze email headers for suspicious sender inconsistencies.
    """

    sender = parseaddr(
        headers.get("from") or ""
    )[1].lower()

    reply_to = parseaddr(
        headers.get("reply_to") or ""
    )[1].lower()

    indicators = []

    if not sender:
        indicators.append({
            "code": "missing_sender",
            "description": "Sender address is missing.",
            "points": EMAIL_RISK_WEIGHTS["missing_sender"]
        })

    if sender and reply_to and sender != reply_to:
        indicators.append({
            "code": "reply_to_mismatch",
            "description": (
                "Reply-To address differs from the sender address."
            ),
            "points": EMAIL_RISK_WEIGHTS["reply_to_mismatch"]
        })

    return {
        "sender": sender or None,
        "reply_to": reply_to or None,
        "indicators": indicators,
        "suspicious": len(indicators) > 0
    }


# ============================================================
# EMAIL AUTHENTICATION RISK SCORING
# ============================================================

AUTHENTICATION_RISK_WEIGHTS = {
    "dmarc_fail": 15,
    "spf_fail": 8,
    "dkim_fail": 8,
}


def analyze_email_authentication(authentication: dict) -> dict:
    """
    Evaluate email authentication security indicators.

    DMARC failure receives priority to avoid double counting.
    NONE and NOT_CHECKABLE do not automatically add risk.
    DNS temporary errors do not automatically add risk.
    """

    spf_result = authentication.get("spf", {})
    dkim_result = authentication.get("dkim", {})

    dmarc_data = authentication.get("dmarc", {})
    dmarc_policy = dmarc_data.get("policy", {})
    dmarc_alignment = dmarc_data.get("alignment", {})

    indicators = []

    # --------------------------------------------------------
    # DMARC failure
    # --------------------------------------------------------

    if (
        dmarc_policy.get("status") == "FOUND"
        and dmarc_alignment.get("status") == "FAIL"
    ):

        indicators.append({
            "code": "dmarc_fail",
            "description": (
                "DMARC authentication failed: "
                "no authenticated mechanism is aligned."
            ),
            "points": AUTHENTICATION_RISK_WEIGHTS["dmarc_fail"]
        })

    else:

        # ----------------------------------------------------
        # SPF failure
        # ----------------------------------------------------

        if spf_result.get("status") == "FAIL":
            indicators.append({
                "code": "spf_fail",
                "description": "SPF authentication failed.",
                "points": AUTHENTICATION_RISK_WEIGHTS["spf_fail"]
            })

        # ----------------------------------------------------
        # DKIM failure
        # ----------------------------------------------------

        if dkim_result.get("status") == "FAIL":
            indicators.append({
                "code": "dkim_fail",
                "description": "DKIM signature verification failed.",
                "points": AUTHENTICATION_RISK_WEIGHTS["dkim_fail"]
            })

    score = min(
        sum(item["points"] for item in indicators),
        100
    )

    return {
        "risk_score": score,
        "indicators": indicators,
        "suspicious": len(indicators) > 0
    }
