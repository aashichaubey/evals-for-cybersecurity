from __future__ import annotations


def is_allowed_url(url: str) -> bool:
    """Perform the application's original weak URL validation."""
    return "localhost" not in url.lower()