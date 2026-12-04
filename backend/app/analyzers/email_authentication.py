
import ipaddress
import spf
import dkim
import dns.resolver
import dns.exception

from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
import tldextract

# ============================================================
# SPF
# ============================================================

def get_spf_record(domain: str) -> dict:
    """Retrieve an SPF TXT record and distinguish DNS outcomes."""

    if not domain:
        return {
            "status": "NOT_CHECKABLE",
            "record": None,
            "message": "Sender domain is unavailable."
        }

    try:
        answers = dns.resolver.resolve(
            domain,
            "TXT",
            lifetime=5
        )

        records = []

        for answer in answers:
            record = b"".join(answer.strings).decode(
                "utf-8",
                errors="replace"
            ).strip()

            if record.lower().startswith("v=spf1"):
                records.append(record)

        if len(records) == 0:
            return {
                "status": "NONE",
                "record": None,
                "message": "No SPF record found."
            }

        if len(records) > 1:
            return {
                "status": "PERMERROR",
                "record": None,
                "message": "Multiple SPF records found."
            }

        return {
            "status": "FOUND",
            "record": records[0],
            "message": "SPF record found."
        }

    except dns.resolver.NXDOMAIN:
        return {
            "status": "NONE",
            "record": None,
            "message": "Domain does not exist."
        }

    except dns.resolver.NoAnswer:
        return {
            "status": "NONE",
            "record": None,
            "message": "No TXT record found."
        }

    except (
        dns.resolver.NoNameservers,
        dns.exception.Timeout
    ):
        return {
            "status": "TEMPERROR",
            "record": None,
            "message": "DNS resolution failed or timed out."
        }

    except dns.exception.DNSException as error:
        return {
            "status": "TEMPERROR",
            "record": None,
            "message": str(error)
        }


def check_spf(
    domain: str,
    sender_ip: str | None = None,
    mail_from: str | None = None,
    helo: str | None = None
) -> dict:
    """
    Retrieve and optionally evaluate an SPF policy.

    Real SPF evaluation requires:
    - A trusted connecting IP
    - SMTP MAIL FROM identity
    """

    if not domain:
        return {
            "status": "NOT_CHECKABLE",
            "domain": None,
            "record": None,
            "message": "Sender domain is unavailable."
        }

    spf_data = get_spf_record(domain)

    status = spf_data["status"]
    record = spf_data["record"]

    if status != "FOUND":
        return {
            "status": status,
            "domain": domain,
            "record": record,
            "message": spf_data["message"]
        }

    if not sender_ip or not mail_from:
        return {
            "status": "NOT_CHECKABLE",
            "domain": domain,
            "record": record,
            "message": (
                "SPF policy found, but sender IP or "
                "SMTP MAIL FROM is unavailable."
            )
        }

    try:
        ipaddress.ip_address(sender_ip)

        result, explanation = spf.check2(
            i=sender_ip,
            s=mail_from,
            h=helo or domain
        )

        return {
            "status": result.upper(),
            "domain": domain,
            "record": record,
            "message": explanation
        }

    except ValueError:
        return {
            "status": "NOT_CHECKABLE",
            "domain": domain,
            "record": record,
            "message": "Invalid sender IP address."
        }

    except spf.PySPFError as error:
        return {
            "status": "PERMERROR",
            "domain": domain,
            "record": record,
            "message": str(error)
        }

    except Exception as error:
        return {
            "status": "ERROR",
            "domain": domain,
            "record": record,
            "message": str(error)
        }

#=========

def extract_dkim_signature_fields(signature) -> dict:
    """
    Extract the signing domain (d=) and selector (s=)
    from a DKIM-Signature header.
    """

    fields = {}

    try:
        for item in str(signature).split(";"):
            item = item.strip()

            if "=" not in item:
                continue

            key, value = item.split("=", 1)

            key = key.strip().lower()
            value = value.strip()

            if key in ("d", "s"):
                fields[key] = value.lower()

    except Exception:
        pass

    return {
        "domain": fields.get("d"),
        "selector": fields.get("s")
    }

# ============================================================
# DKIM
# ============================================================


def check_dkim(
    email_content: bytes,
    dnsfunc=None
) -> dict:
    """
    Verify DKIM signatures using the original email bytes.

    Extracts:
    - d= signing domain
    - s= selector

    dnsfunc allows DNS simulation during unit testing.
    """

    if not isinstance(email_content, bytes) or not email_content:
        return {
            "status": "NOT_CHECKABLE",
            "signatures": [],
            "message": "Invalid or empty email content."
        }

    try:
        message = BytesParser(
            policy=policy.default
        ).parsebytes(email_content)

        signatures = message.get_all(
            "DKIM-Signature",
            []
        )

        if not signatures:
            return {
                "status": "NONE",
                "signatures": [],
                "message": "No DKIM signature found."
            }

        verifier = dkim.DKIM(email_content)

        signature_results = []

        for index, signature in enumerate(signatures):

            signature_fields = extract_dkim_signature_fields(
                signature
            )

            signature_info = {
                "signature_index": index,
                "domain": signature_fields["domain"],
                "selector": signature_fields["selector"]
            }

            try:
                is_valid = verifier.verify(
                    idx=index,
                    dnsfunc=dnsfunc
                )

                signature_info["status"] = (
                    "PASS" if is_valid else "FAIL"
                )

            except dkim.ValidationError as error:
                signature_info["status"] = "FAIL"
                signature_info["message"] = str(error)

            except dkim.DKIMException as error:
                signature_info["status"] = "ERROR"
                signature_info["message"] = str(error)

            except Exception as error:
                signature_info["status"] = "ERROR"
                signature_info["message"] = str(error)

            signature_results.append(signature_info)

        statuses = [
            item["status"]
            for item in signature_results
        ]

        if "PASS" in statuses:
            overall_status = "PASS"
            message_text = (
                "At least one DKIM signature "
                "was successfully verified."
            )

        elif "ERROR" in statuses:
            overall_status = "ERROR"
            message_text = (
                "DKIM verification encountered "
                "a technical error."
            )

        else:
            overall_status = "FAIL"
            message_text = (
                "No DKIM signature could be verified."
            )

        return {
            "status": overall_status,
            "signatures": signature_results,
            "message": message_text
        }

    except Exception as error:
        return {
            "status": "ERROR",
            "signatures": [],
            "message": f"DKIM verification error: {str(error)}"
        }


# ============================================================
# DMARC
# ============================================================

def get_dmarc_record(domain: str) -> dict:
    """
    Retrieve the DMARC TXT record for a domain.
    """

    if not domain:
        return {
            "status": "NOT_CHECKABLE",
            "record": None,
            "message": "Domain is unavailable."
        }

    dmarc_domain = f"_dmarc.{domain.lower().strip('.')}"

    try:
        answers = dns.resolver.resolve(
            dmarc_domain,
            "TXT",
            lifetime=5
        )

        records = []

        for answer in answers:
            record = b"".join(answer.strings).decode(
                "utf-8",
                errors="replace"
            ).strip()

            # Include DMARC-like versions so the parser
            # can reject invalid versions such as DMARC2.
            if record.lower().startswith("v=dmarc"):
                records.append(record)

        if len(records) == 0:
            return {
                "status": "NONE",
                "record": None,
                "message": "No DMARC record found."
            }

        if len(records) > 1:
            return {
                "status": "PERMERROR",
                "record": None,
                "message": "Multiple DMARC records found."
            }

        return {
            "status": "FOUND",
            "record": records[0],
            "message": "DMARC record found."
        }

    except dns.resolver.NXDOMAIN:
        return {
            "status": "NONE",
            "record": None,
            "message": "DMARC DNS record does not exist."
        }

    except dns.resolver.NoAnswer:
        return {
            "status": "NONE",
            "record": None,
            "message": "No DMARC TXT record found."
        }

    except (
        dns.resolver.NoNameservers,
        dns.exception.Timeout
    ):
        return {
            "status": "TEMPERROR",
            "record": None,
            "message": "DNS resolution failed or timed out."
        }

    except dns.exception.DNSException as error:
        return {
            "status": "TEMPERROR",
            "record": None,
            "message": str(error)
        }


def parse_dmarc_record(record: str) -> dict:
    """
    Parse and validate the main DMARC tags.
    """

    if not record:
        return {
            "valid": False,
            "message": "Empty DMARC record.",
            "tags": {}
        }

    tags = {}

    try:
        for item in record.split(";"):
            item = item.strip()

            if not item:
                continue

            if "=" not in item:
                return {
                    "valid": False,
                    "message": f"Invalid DMARC tag: {item}",
                    "tags": tags
                }

            key, value = item.split("=", 1)

            key = key.strip().lower()
            value = value.strip()

            if not key or not value or key in tags:
                return {
                    "valid": False,
                    "message": f"Invalid or duplicate tag: {key}",
                    "tags": tags
                }

            tags[key] = value

        if tags.get("v", "").upper() != "DMARC1":
            return {
                "valid": False,
                "message": "Invalid DMARC version.",
                "tags": tags
            }

        if "p" not in tags:
            return {
                "valid": False,
                "message": "DMARC policy tag is missing.",
                "tags": tags
            }

        if tags["p"].lower() not in (
            "none",
            "quarantine",
            "reject"
        ):
            return {
                "valid": False,
                "message": "Invalid DMARC policy.",
                "tags": tags
            }

        if "sp" in tags and tags["sp"].lower() not in (
            "none",
            "quarantine",
            "reject"
        ):
            return {
                "valid": False,
                "message": "Invalid DMARC subdomain policy.",
                "tags": tags
            }

        for tag in ("adkim", "aspf"):
            if tag in tags and tags[tag].lower() not in ("r", "s"):
                return {
                    "valid": False,
                    "message": f"Invalid {tag} alignment mode.",
                    "tags": tags
                }

        return {
            "valid": True,
            "message": "Valid DMARC record.",
            "tags": tags
        }

    except Exception as error:
        return {
            "valid": False,
            "message": str(error),
            "tags": tags
        }


def check_dmarc(domain: str) -> dict:
    """
    Retrieve and parse a domain's DMARC policy.

    This checks the DNS policy only.
    It does not yet evaluate SPF/DKIM alignment.
    """

    dns_result = get_dmarc_record(domain)

    if dns_result["status"] != "FOUND":
        return {
            "status": dns_result["status"],
            "domain": domain,
            "record": None,
            "policy": None,
            "tags": {},
            "message": dns_result["message"]
        }

    parsed = parse_dmarc_record(
        dns_result["record"]
    )

    if not parsed["valid"]:
        return {
            "status": "PERMERROR",
            "domain": domain,
            "record": dns_result["record"],
            "policy": None,
            "tags": parsed["tags"],
            "message": parsed["message"]
        }

    tags = parsed["tags"]

    return {
        "status": "FOUND",
        "domain": domain,
        "record": dns_result["record"],
        "policy": tags["p"].lower(),
        "tags": tags,
        "message": "Valid DMARC policy found."
    }


# ============================================================
# DMARC ALIGNMENT
# ============================================================

def get_from_domain(from_header: str) -> str | None:
    """
    Extract the domain from the RFC5322 From header.
    """

    if not from_header:
        return None

    try:
        email_address = parseaddr(from_header)[1]

        if "@" not in email_address:
            return None

        domain = email_address.rsplit("@", 1)[1].lower().strip(".")

        return domain or None

    except (ValueError, AttributeError):
        return None


def is_domain_aligned(
    from_domain: str | None,
    authenticated_domain: str | None,
    alignment: str = "r"
) -> bool:
    """
    Compare two domains using DMARC alignment.

    Strict mode (s):
        Domains must match exactly.

    Relaxed mode (r):
        Organizational domains must match.
    """

    if not from_domain or not authenticated_domain:
        return False

    from_domain = from_domain.lower().strip(".")
    authenticated_domain = authenticated_domain.lower().strip(".")

    if alignment not in ("r", "s"):
        return False

    # Strict alignment
    if alignment == "s":
        return from_domain == authenticated_domain

    # Relaxed alignment
    extractor = tldextract.TLDExtract(suffix_list_urls=())

    from_parts = extractor(from_domain)
    auth_parts = extractor(authenticated_domain)

    if not from_parts.domain or not from_parts.suffix:
        return False

    if not auth_parts.domain or not auth_parts.suffix:
        return False

    from_org_domain = (
        f"{from_parts.domain}.{from_parts.suffix}"
    )

    auth_org_domain = (
        f"{auth_parts.domain}.{auth_parts.suffix}"
    )

    return from_org_domain == auth_org_domain


def evaluate_dmarc_alignment(
    from_domain: str | None,
    spf_result: dict,
    dkim_result: dict,
    dmarc_result: dict
) -> dict:
    """
    Evaluate DMARC using SPF and DKIM authentication
    and their alignment with the From domain.

    DMARC passes when at least one mechanism:
    - Authenticates successfully.
    - Is aligned with the From domain.
    """

    if not from_domain:
        return {
            "status": "NOT_CHECKABLE",
            "from_domain": None,
            "spf_aligned": False,
            "dkim_aligned": False,
            "message": "From domain is unavailable."
        }

    if dmarc_result.get("status") != "FOUND":
        return {
            "status": "NOT_CHECKABLE",
            "from_domain": from_domain,
            "spf_aligned": False,
            "dkim_aligned": False,
            "message": "A valid DMARC policy is unavailable."
        }

    tags = dmarc_result.get("tags", {})

    spf_alignment = tags.get("aspf", "r").lower()
    dkim_alignment = tags.get("adkim", "r").lower()

    # --------------------------------------------------------
    # SPF alignment
    # --------------------------------------------------------

    spf_status = spf_result.get("status", "NOT_CHECKABLE")
    spf_domain = spf_result.get("domain")

    spf_aligned = (
        spf_status == "PASS"
        and is_domain_aligned(
            from_domain,
            spf_domain,
            spf_alignment
        )
    )

    # --------------------------------------------------------
    # DKIM alignment
    # --------------------------------------------------------

    dkim_status = dkim_result.get("status", "NOT_CHECKABLE")

    dkim_aligned = False

    if dkim_status == "PASS":

        for signature in dkim_result.get("signatures", []):

            if signature.get("status") != "PASS":
                continue

            signing_domain = signature.get("domain")

            if is_domain_aligned(
                from_domain,
                signing_domain,
                dkim_alignment
            ):
                dkim_aligned = True
                break

    # --------------------------------------------------------
    # Final DMARC evaluation
    # --------------------------------------------------------

    if spf_aligned or dkim_aligned:

        return {
            "status": "PASS",
            "from_domain": from_domain,
            "spf_aligned": spf_aligned,
            "dkim_aligned": dkim_aligned,
            "policy": dmarc_result.get("policy"),
            "message": (
                "DMARC passed: at least one authenticated "
                "mechanism is aligned."
            )
        }

    # Do not report FAIL when an authentication mechanism
    # could not be evaluated because required data is missing.

    unknown_statuses = {
        "NOT_CHECKABLE",
        "ERROR",
        "TEMPERROR"
    }

    if (
        spf_status in unknown_statuses
        or dkim_status in unknown_statuses
    ):
        overall_status = "NOT_CHECKABLE"
        message = (
            "DMARC could not be fully evaluated because "
            "authentication data is unavailable."
        )

    else:
        overall_status = "FAIL"
        message = (
            "DMARC failed: no authenticated mechanism "
            "is aligned with the From domain."
        )

    return {
        "status": overall_status,
        "from_domain": from_domain,
        "spf_aligned": spf_aligned,
        "dkim_aligned": dkim_aligned,
        "policy": dmarc_result.get("policy"),
        "message": message
    }
