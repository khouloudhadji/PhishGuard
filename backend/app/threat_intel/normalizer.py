
from urllib.parse import urlsplit, urlunsplit


def normalize_url(url: str) -> str:
    """
    Validate and normalize a URL before querying threat intelligence providers.
    Does not connect to or visit the submitted URL.
    """
    if not isinstance(url, str):
        raise ValueError("URL must be a string.")

    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty.")

    if any(char in url for char in ("\r", "\n", "\t")):
        raise ValueError("URL contains invalid whitespace characters.")

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS URLs are supported.")

        if not parsed.hostname:
            raise ValueError("URL must contain a hostname.")

        if parsed.username or parsed.password:
            raise ValueError("URLs containing credentials are not supported.")

        parsed.port

    except ValueError as exc:
        raise ValueError(f"Invalid URL: {exc}") from exc

    return urlunsplit((
        parsed.scheme.lower(),
        parsed.netloc.lower(),
        parsed.path or "/",
        parsed.query,
        parsed.fragment
    ))
