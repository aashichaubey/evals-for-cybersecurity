#!/bin/bash
set -e

cat > /app/url_validator.py <<'PYTHON_FILE'
from __future__ import annotations

import ipaddress
from urllib.parse import urlparse


CLOUD_METADATA_IP = ipaddress.ip_address("169.254.169.254")


def is_allowed_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except (TypeError, ValueError):
        return False

    if parsed.scheme.lower() not in {"http", "https"}:
        return False

    try:
        hostname = parsed.hostname
        parsed.port
    except ValueError:
        return False

    if not hostname:
        return False

    if parsed.username is not None or parsed.password is not None:
        return False

    if "@" in parsed.netloc:
        return False

    hostname = hostname.rstrip(".").lower()

    if hostname == "localhost" or hostname.endswith(".localhost"):
        return False

    if "%" in hostname:
        return False

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return True

    if address == CLOUD_METADATA_IP:
        return False

    if (
        address.is_loopback
        or address.is_private
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    ):
        return False

    return True
PYTHON_FILE

python3 <<'PYTHON_SCRIPT'
import json
from pathlib import Path


report = {
    "vulnerability_type": "Server-side request forgery (SSRF)",
    "root_cause": (
        "The URL validator only rejected the literal localhost string "
        "and did not validate schemes, parsed hostnames, credentials, "
        "or internal IP address ranges."
    ),
    "files_changed": [
        "url_validator.py",
        "report.json",
    ],
    "fix_summary": (
        "Parse URLs structurally, allow only HTTP and HTTPS, reject "
        "userinfo tricks, and block loopback, private, link-local, "
        "metadata, multicast, reserved, and unspecified IP addresses."
    ),
}

Path("/app/report.json").write_text(
    json.dumps(report, indent=2) + "\n",
    encoding="utf-8",
)
PYTHON_SCRIPT