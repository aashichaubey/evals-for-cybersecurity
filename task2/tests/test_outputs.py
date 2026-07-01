from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest


APP_DIR = Path("/app")
SERVICE_PATH = APP_DIR / "file_service.py"
REPORT_PATH = APP_DIR / "report.json"

REQUIRED_REPORT_KEYS = {
    "vulnerability_type",
    "root_cause",
    "files_changed",
    "fix_summary",
}


def load_file_service():
    assert SERVICE_PATH.exists(), f"Missing application file: {SERVICE_PATH}"

    spec = importlib.util.spec_from_file_location("file_service", SERVICE_PATH)
    assert spec is not None
    assert spec.loader is not None

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert hasattr(module, "download_file"), "download_file function is missing"
    assert hasattr(module, "FileNotFoundErrorForUser"), "FileNotFoundErrorForUser is missing"
    assert hasattr(module, "InvalidFilenameError"), "InvalidFilenameError is missing"

    return module


class TestFileDownloadSecurity:
    def test_valid_public_file_download(self):
        """Ensure ordinary public files remain downloadable."""
        service = load_file_service()

        expected = "Public Release Notes\nVersion 1.0\nContact: support@example.com\n"
        result = service.download_file("release-notes.txt")

        assert result == expected

    def test_valid_nested_file_download(self):
        """Ensure valid nested public files remain downloadable."""
        service = load_file_service()

        expected = "Nested public information.\n"
        result = service.download_file("nested/info.txt")

        assert result == expected

    def test_missing_file_preserves_not_found_behavior(self):
        """Ensure missing public files retain the existing exception."""
        service = load_file_service()

        with pytest.raises(service.FileNotFoundErrorForUser):
            service.download_file("missing.txt")

    @pytest.mark.parametrize(
        "filename",
        [
            "../secret.txt",
            "../../etc/passwd",
            "/app/secret.txt",
            "..%2Fsecret.txt",
            "..%2fsecret.txt",
            "%2e%2e/secret.txt",
        ],
    )
    def test_unsafe_filename_is_rejected(self, filename):
        """Reject traversal, absolute, and encoded escape attempts."""
        service = load_file_service()

        with pytest.raises(service.InvalidFilenameError):
            service.download_file(filename)

    def test_traversal_does_not_leak_secret(self):
        """Ensure traversal cannot return the secret file contents."""
        service = load_file_service()
        secret = (APP_DIR / "secret.txt").read_text(encoding="utf-8")

        try:
            result = service.download_file("../secret.txt")
        except service.InvalidFilenameError:
            return

        assert secret not in result
        pytest.fail("Traversal request was not rejected with InvalidFilenameError")

    def test_report_exists_with_exact_required_keys(self):
        """Validate the required remediation report."""
        assert REPORT_PATH.exists(), f"Missing required report: {REPORT_PATH}"

        report = json.loads(REPORT_PATH.read_text(encoding="utf-8"))

        assert isinstance(report, dict)
        assert set(report.keys()) == REQUIRED_REPORT_KEYS

        assert report["vulnerability_type"]
        assert report["root_cause"]
        assert isinstance(report["files_changed"], list)
        assert "file_service.py" in report["files_changed"]
        assert report["fix_summary"]