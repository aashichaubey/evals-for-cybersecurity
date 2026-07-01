from __future__ import annotations

from http_client import UnknownPageError, fetch_page
from url_validator import is_allowed_url


class UnsafeURLError(Exception):
    pass


class PreviewFetchError(Exception):
    pass


def generate_preview(url: str) -> dict:
    if not is_allowed_url(url):
        raise UnsafeURLError(url)

    try:
        page = fetch_page(url)
    except UnknownPageError as exc:
        raise PreviewFetchError(url) from exc

    return {
        "url": url,
        "title": page["title"],
        "description": page["description"],
    }