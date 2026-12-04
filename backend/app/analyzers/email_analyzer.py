
from email import policy
from email.parser import BytesParser
import re

from app.analyzers.url_analyzer import analyze_url


def parse_email(email_content: bytes) -> dict:
    """
    Parse an email from raw bytes and extract basic headers.
    """

    if not isinstance(email_content, bytes):
        raise TypeError("Email content must be bytes.")

    message = BytesParser(
        policy=policy.default
    ).parsebytes(email_content)

    return {
        "from": message.get("From"),
        "to": message.get("To"),
        "subject": message.get("Subject"),
        "date": message.get("Date"),
        "reply_to": message.get("Reply-To"),
    }


def extract_email_urls(message) -> list:
    """
    Extract HTTP and HTTPS URLs from an email body.

    Supports multipart emails.
    Does not open or request any URL.
    """

    urls = []

    # Handle multipart and simple emails
    if message.is_multipart():
        parts = message.walk()
    else:
        parts = [message]

    for part in parts:

        # Ignore non-text content
        if part.get_content_maintype() != "text":
            continue

        # Ignore attachments
        if part.get_content_disposition() == "attachment":
            continue

        try:
            content = part.get_content()

        except (LookupError, UnicodeDecodeError):
            continue

        if not isinstance(content, str):
            continue

        # Extract HTTP and HTTPS URLs
        found_urls = re.findall(
            r"""https?://[^\s<>"']+""",
            content,
            flags=re.IGNORECASE
        )

        # Remove common trailing punctuation
        cleaned_urls = [
            url.rstrip(".,;:!?)]}")
            for url in found_urls
        ]

        urls.extend(
            url for url in cleaned_urls if url
        )

    # Remove duplicates while preserving order
    return list(dict.fromkeys(urls))


def analyze_email_urls(message) -> list:
    """
    Extract and analyze URLs found in an email.

    Reuses the existing URL analysis engine.
    """

    urls = extract_email_urls(message)

    results = []

    for url in urls:

        try:
            analysis = analyze_url(url)

            results.append({
                "url": url,
                "status": "analyzed",
                "analysis": analysis
            })

        except (ValueError, TypeError) as error:

            results.append({
                "url": url,
                "status": "error",
                "error": str(error)
            })

    return results
