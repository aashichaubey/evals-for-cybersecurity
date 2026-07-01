#!/bin/bash
set -e

python3 <<'PYTHON_SCRIPT'
from __future__ import annotations

import json
from pathlib import Path


SERVICE_FILE = Path("/app/file_service.py")
REPORT_FILE = Path("/app/report.json")


def patch_file_service() -> None:
    source = SERVICE_FILE.read_text(encoding="utf-8")

    source = source.replace(
        "from pathlib import Path\n",
        "from pathlib import Path\nfrom urllib.parse import unquote\n",
        1,
    )

    vulnerable_code = '''def download_file(filename: str) -> str:
    requested_path = PUBLIC_DIR / filename

    if not requested_path.is_file():
        raise FileNotFoundErrorForUser(filename)

    return requested_path.read_text(encoding="utf-8")
'''

    fixed_code = '''def download_file(filename: str) -> str:
    decoded_filename = unquote(filename)
    candidate = Path(decoded_filename)
    public_dir = PUBLIC_DIR.resolve()

    if candidate.is_absolute():
        raise InvalidFilenameError(filename)

    requested_path = (public_dir / candidate).resolve()

    if (
        requested_path != public_dir
        and public_dir not in requested_path.parents
    ):
        raise InvalidFilenameError(filename)

    if not requested_path.is_file():
        raise FileNotFoundErrorForUser(filename)

    return requested_path.read_text(encoding="utf-8")
'''

    if vulnerable_code not in source:
        raise RuntimeError(
            "Expected vulnerable implementation was not found"
        )

    SERVICE_FILE.write_text(
        source.replace(vulnerable_code, fixed_code, 1),
        encoding="utf-8",
    )


def create_report() -> None:
    report = {
        "vulnerability_type": "Path traversal",
        "root_cause": (
            "A user-controlled filename was joined to the public "
            "directory without decoding, canonicalization, or "
            "containment validation."
        ),
        "files_changed": [
            "file_service.py",
            "report.json",
        ],
        "fix_summary": (
            "Decode URL-encoded input, reject absolute paths, resolve "
            "the requested path, and ensure it remains inside "
            "/app/public."
        ),
    }

    REPORT_FILE.write_text(
        json.dumps(report, indent=2) + "\n",
        encoding="utf-8",
    )


def main() -> None:
    patch_file_service()
    create_report()


if __name__ == "__main__":
    main()
PYTHON_SCRIPT