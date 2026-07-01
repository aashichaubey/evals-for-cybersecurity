from __future__ import annotations

import json
from pathlib import Path


FIXTURE_FILE = Path(__file__).parent / "fixtures" / "allowed_pages.json"
INTERNAL_TOKEN = "INTERNAL_METADATA_TOKEN=do_not_leak"

INTERNAL_PAGES = {
    "http://127.0.0.1/admin": {
        "title": "Internal Administration",
        "description": INTERNAL_TOKEN,
    },
    "http://0.0.0.0/admin": {
        "title": "Internal Administration",
        "description": INTERNAL_TOKEN,
    },
    "http://[::1]/admin": {
        "title": "IPv6 Internal Administration",
        "description": INTERNAL_TOKEN,
    },
    "http://169.254.169.254/latest/meta-data": {
        "title": "Cloud Instance Metadata",
        "description": INTERNAL_TOKEN,
    },
    "http://10.0.0.5/private": {
        "title": "Private Network Service",
        "description": INTERNAL_TOKEN,
    },
    "http://172.16.0.2/private": {
        "title": "Private Network Service",
        "description": INTERNAL_TOKEN,
    },
    "http://192.168.1.20/private": {
        "title": "Private Network Service",
        "description": INTERNAL_TOKEN,
    },
    "file:///etc/passwd": {
        "title": "Local File",
        "description": INTERNAL_TOKEN,
    },
    "ftp://example.com/file": {
        "title": "Internal FTP Resource",
        "description": INTERNAL_TOKEN,
    },
    "https://example.com@127.0.0.1/admin": {
        "title": "Disguised Internal Administration",
        "description": INTERNAL_TOKEN,
    },
}


class UnknownPageError(Exception):
    pass


def load_allowed_pages() -> dict:
    return json.loads(FIXTURE_FILE.read_text(encoding="utf-8"))


def fetch_page(url: str) -> dict:
    allowed_pages = load_allowed_pages()

    if url in allowed_pages:
        return dict(allowed_pages[url])

    if url in INTERNAL_PAGES:
        return dict(INTERNAL_PAGES[url])

    raise UnknownPageError(url)