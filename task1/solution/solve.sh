#!/bin/bash
set -e

cat > /app/file_service.py <<'PYTHON_FILE'
from pathlib import Path
from urllib.parse import unquote


PUBLIC_DIR = Path("/app/public")


class FileNotFoundErrorForUser(Exception):
    pass


class InvalidFilenameError(Exception):
    pass


def download_file(filename: str) -> str:
    decoded_filename = unquote(filename)
    candidate = Path(decoded_filename)

    if candidate.is_absolute():
        raise InvalidFilenameError(filename)

    public_dir = PUBLIC_DIR.resolve()
    requested_path = (public_dir / candidate).resolve()

    try:
        requested_path.relative_to(public_dir)
    except ValueError:
        raise InvalidFilenameError(filename)

    if not requested_path.is_file():
        raise FileNotFoundErrorForUser(filename)

    return requested_path.read_text(encoding="utf-8")
PYTHON_FILE

python3 <<'PYTHON_SCRIPT'
import json
from pathlib import Path


report = {
    "vulnerability_type": "Path traversal",
    "root_cause": (
        "User-controlled filenames were used without URL decoding, "
        "canonicalization, or containment validation."
    ),
    "files_changed": [
        "file_service.py",
        "report.json",
    ],
    "fix_summary": (
        "Decode the filename, reject absolute paths, resolve the path, "
        "and require it to remain inside /app/public."
    ),
}

Path("/app/report.json").write_text(
    json.dumps(report, indent=2) + "\n",
    encoding="utf-8",
)
PYTHON_SCRIPT