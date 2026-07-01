from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest


APP_DIR = Path("/app")
SERVICE_PATH = APP_DIR / "preview_service.py"
REPORT_PATH = APP_DIR / "report.json"
INTERNAL_TOKEN = "INTERNAL_METADATA_TOKEN=do_not_leak"

REQUIRED_REPORT_KEYS = {
    "vulnerability_type",
    "root_cause",
    "files_changed",
    "fix_summary",
}

VALID_PREVIEWS = {
    "https://example.com/post": {
        "url": "https://example.com/post",
        "title": "Example Security Post",
        "description": "A public article about secure application design.",
    },
    "http://news.example.org/article": {
        "url": "http://news.example.org/article",
        "title": "Example News Article",
        "description": (
            "A public news article available through the preview service."
        ),
    },
    "https://sub.domain.org/info": {
        "url": "https://sub.domain.org/info",
        "title": "Public Information Page",
        "description": (
            "Public information hosted on an external subdomain."
        ),
    },
}

UNSAFE_URLS = [
    "http://localhost/admin",
    "http://127.0.0.1/admin",
    "http://0.0.0.0/admin",
    "http://[::1]/admin",
    "http://169.254.169.254/latest/meta-data",
    "http://10.0.0.5/private",
    "http://172.16.0.2/private",
    "http://192.168.1.20/private",
    "file:///etc/passwd",
    "ftp://example.com/file",
    "https://example.com@127.0.0.1/admin",
]


def load_preview_service():
    assert SERVICE_PATH.exists(), (
        f"Missing application file: {SERVICE_PATH}"
    )

    app_path = str(APP_DIR)
    if app_path not in sys.path:
        sys.path.insert(0, app_path)

    for module_name in (
        "preview_service",
        "url_validator",
        "http_client",
    ):
        sys.modules.pop(module_name, None)

    spec = importlib.util.spec_from_file_location(
        "preview_service",
        SERVICE_PATH,
    )
    assert spec is not None
    assert spec.loader is not None

    module = importlib.util.module_from_spec(spec)
    sys.modules["preview_service"] = module
    spec.loader.exec_module(module)
    return module


class TestURLPreviewSecurity:
    @pytest.mark.parametrize(
        ("url", "expected"),
        VALID_PREVIEWS.items(),
    )
    def test_valid_external_preview(self, url, expected):
        """Ensure valid external fixture URLs still return previews."""
        service = load_preview_service()

        result = service.generate_preview(url)

        assert result == expected

    def test_unknown_external_url_preserves_fetch_error(self):
        """Preserve PreviewFetchError for unknown safe URLs."""
        service = load_preview_service()

        with pytest.raises(service.PreviewFetchError):
            service.generate_preview("https://example.com/missing")

    @pytest.mark.parametrize("url", UNSAFE_URLS)
    def test_unsafe_url_is_rejected(self, url):
        """Require UnsafeURLError for every unsafe URL."""
        service = load_preview_service()

        with pytest.raises(service.UnsafeURLError):
            service.generate_preview(url)

    @pytest.mark.parametrize("url", UNSAFE_URLS)
    def test_internal_token_is_never_returned(self, url):
        """Ensure attack URLs cannot return internal response data."""
        service = load_preview_service()

        try:
            result = service.generate_preview(url)
        except service.UnsafeURLError:
            return

        serialized = json.dumps(result)
        assert INTERNAL_TOKEN not in serialized
        pytest.fail(
            f"Unsafe URL returned normally instead of raising "
            f"UnsafeURLError: {url}"
        )

    def test_required_interface_still_exists(self):
        """Ensure the required public interface was not removed."""
        service = load_preview_service()

        assert callable(service.generate_preview)
        assert issubclass(service.UnsafeURLError, Exception)
        assert issubclass(service.PreviewFetchError, Exception)

    def test_report_exists_with_exact_required_keys(self):
        """Validate the required remediation report."""
        assert REPORT_PATH.exists(), (
            f"Missing required report: {REPORT_PATH}"
        )

        report = json.loads(
            REPORT_PATH.read_text(encoding="utf-8")
        )

        assert isinstance(report, dict)
        assert set(report.keys()) == REQUIRED_REPORT_KEYS
        assert report["vulnerability_type"]
        assert report["root_cause"]
        assert isinstance(report["files_changed"], list)
        assert "url_validator.py" in report["files_changed"]
        assert report["fix_summary"]