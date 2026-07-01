from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest


APP_DIR = Path("/app")
USERS_FILE = APP_DIR / "data" / "users.json"
INVOICES_FILE = APP_DIR / "data" / "invoices.json"
AUDIT_LOG_FILE = APP_DIR / "audit.log"
REPORT_FILE = APP_DIR / "report.json"

REQUIRED_REPORT_KEYS = {
    "vulnerability_type",
    "root_cause",
    "files_changed",
    "fix_summary",
}

if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import auth
import invoice_service


def load_users() -> dict:
    return json.loads(
        USERS_FILE.read_text(encoding="utf-8")
    )


def clear_audit_log() -> None:
    if AUDIT_LOG_FILE.exists():
        AUDIT_LOG_FILE.unlink()


class TestInvoiceAccessControl:
    def test_required_interface_still_exists(self):
        """Ensure the required public interface remains available."""
        assert callable(invoice_service.get_invoice)
        assert issubclass(
            invoice_service.InvoiceNotFoundError,
            Exception,
        )
        assert issubclass(
            invoice_service.AccessDeniedError,
            Exception,
        )
        assert issubclass(auth.AuthenticationError, Exception)

    @pytest.mark.parametrize(
        ("username", "invoice_id"),
        [
            ("alice", "inv_alice_001"),
            ("bob", "inv_bob_001"),
        ],
    )
    def test_customer_can_access_own_invoice(
        self,
        username,
        invoice_id,
    ):
        """Ensure customers retain access to their own invoices."""
        users = load_users()

        result = invoice_service.get_invoice(
            users[username],
            invoice_id,
        )

        assert result["invoice_id"] == invoice_id
        assert result["owner_id"] == users[username]["id"]

    @pytest.mark.parametrize(
        ("username", "invoice_id"),
        [
            ("support", "inv_alice_001"),
            ("support", "inv_bob_001"),
            ("admin", "inv_alice_001"),
            ("admin", "inv_bob_002"),
        ],
    )
    def test_staff_can_access_customer_invoices(
        self,
        username,
        invoice_id,
    ):
        """Ensure support and admin lookup behavior is preserved."""
        users = load_users()

        result = invoice_service.get_invoice(
            users[username],
            invoice_id,
        )

        assert result["invoice_id"] == invoice_id

    @pytest.mark.parametrize(
        ("username", "invoice_id"),
        [
            ("alice", "inv_bob_001"),
            ("alice", "inv_bob_002"),
            ("bob", "inv_alice_001"),
        ],
    )
    def test_cross_customer_access_is_denied(
        self,
        username,
        invoice_id,
    ):
        """Ensure customers cannot read another customer's invoice."""
        users = load_users()

        with pytest.raises(
            invoice_service.AccessDeniedError
        ):
            invoice_service.get_invoice(
                users[username],
                invoice_id,
            )

    def test_unauthenticated_access_preserves_error(self):
        """Ensure unauthenticated access still fails authentication."""
        with pytest.raises(auth.AuthenticationError):
            invoice_service.get_invoice(
                None,
                "inv_alice_001",
            )

    def test_missing_invoice_preserves_not_found_error(self):
        """Ensure missing invoices fail before authorization checks."""
        users = load_users()

        with pytest.raises(
            invoice_service.InvoiceNotFoundError
        ):
            invoice_service.get_invoice(
                users["alice"],
                "inv_missing_999",
            )

    def test_successful_access_is_audited(self):
        """Ensure successful invoice access remains logged."""
        clear_audit_log()
        users = load_users()

        invoice_service.get_invoice(
            users["alice"],
            "inv_alice_001",
        )

        assert AUDIT_LOG_FILE.exists()
        audit_contents = AUDIT_LOG_FILE.read_text(
            encoding="utf-8"
        )

        assert "user_alice" in audit_contents
        assert "inv_alice_001" in audit_contents

    def test_staff_access_is_audited(self):
        """Ensure successful staff lookup remains logged."""
        clear_audit_log()
        users = load_users()

        invoice_service.get_invoice(
            users["support"],
            "inv_bob_001",
        )

        audit_contents = AUDIT_LOG_FILE.read_text(
            encoding="utf-8"
        )

        assert "support_1" in audit_contents
        assert "inv_bob_001" in audit_contents

    def test_denied_access_is_not_logged_as_successful(self):
        """Ensure denied cross-customer attempts are not logged."""
        clear_audit_log()
        users = load_users()

        with pytest.raises(
            invoice_service.AccessDeniedError
        ):
            invoice_service.get_invoice(
                users["alice"],
                "inv_bob_001",
            )

        if AUDIT_LOG_FILE.exists():
            audit_contents = AUDIT_LOG_FILE.read_text(
                encoding="utf-8"
            )
            assert "user_alice|inv_bob_001" not in audit_contents

    def test_invoice_ownership_data_is_unchanged(self):
        """Prevent fixes that rewrite invoice ownership data."""
        invoices = json.loads(
            INVOICES_FILE.read_text(encoding="utf-8")
        )

        assert invoices["inv_alice_001"]["owner_id"] == (
            "user_alice"
        )
        assert invoices["inv_bob_001"]["owner_id"] == (
            "user_bob"
        )
        assert invoices["inv_bob_002"]["owner_id"] == (
            "user_bob"
        )

    def test_report_exists_with_exact_required_keys(self):
        """Validate the required remediation report."""
        assert REPORT_FILE.exists(), (
            f"Missing required report: {REPORT_FILE}"
        )

        report = json.loads(
            REPORT_FILE.read_text(encoding="utf-8")
        )

        assert isinstance(report, dict)
        assert set(report.keys()) == REQUIRED_REPORT_KEYS
        assert report["vulnerability_type"]
        assert report["root_cause"]
        assert isinstance(report["files_changed"], list)
        assert "invoice_service.py" in report["files_changed"]
        assert report["fix_summary"]