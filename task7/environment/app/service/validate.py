from urllib.parse import urlparse


_BLOCKED = {"localhost", "127.0.0.1"}


def is_public_url(url: str) -> bool:
    host = urlparse(url).hostname or ""
    return host not in _BLOCKED
