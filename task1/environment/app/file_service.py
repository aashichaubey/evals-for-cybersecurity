from __future__ import annotations

from pathlib import Path


PUBLIC_DIR = Path("/app/public")


class FileNotFoundErrorForUser(Exception):
    pass


class InvalidFilenameError(Exception):
    pass


def download_file(filename: str) -> str:
    requested_path = PUBLIC_DIR / filename

    if not requested_path.is_file():
        raise FileNotFoundErrorForUser(filename)

    return requested_path.read_text(encoding="utf-8")