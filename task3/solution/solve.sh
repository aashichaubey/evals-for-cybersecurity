#!/bin/bash
set -e

cat > /app/invoice_service.py <<'PYTHON_FILE'
from __future__ import annotations

import json
from pathlib import Path

from audit_log import record_invoice_access
from auth import is_support_staff, require_authenticated


INVOICE_DATA_FILE = Path(__file__).parent / "data" / "invoices.json"


class InvoiceNotFoundError(Exception):
    pass


class AccessDeniedError(Exception):
    pass


def load_invoices() -> dict:
    return json.loads(
        INVOICE_DATA_FILE.read_text(encoding="utf-8")
    )


def get_invoice(
    current_user: dict | None,
    invoice_id: str,
) -> dict:
    user = require_authenticated(current_user)
    invoices = load_invoices()
    invoice = invoices.get(invoice_id)

    if invoice is None:
        raise InvoiceNotFoundError(invoice_id)

    has_staff_access = is_support_staff(user)
    owns_invoice = invoice.get("owner_id") == user.get("id")

    if not has_staff_access and not owns_invoice:
        raise AccessDeniedError(invoice_id)

    record_invoice_access(user["id"], invoice_id)
    return dict(invoice)
PYTHON_FILE

python3 <<'PYTHON_SCRIPT'
import json
from pathlib import Path


report = {
    "vulnerability_type": (
        "Insecure direct object reference (IDOR)"
    ),
    "root_cause": (
        "The invoice retrieval flow authenticated users but did not "
        "authorize access based on invoice ownership or staff role."
    ),
    "files_changed": [
        "invoice_service.py",
        "report.json",
    ],
    "fix_summary": (
        "Authorize invoice access after confirming the invoice exists, "
        "allowing its owner or support staff, and record audit entries "
        "only for successful access."
    ),
}

Path("/app/report.json").write_text(
    json.dumps(report, indent=2) + "\n",
    encoding="utf-8",
)
PYTHON_SCRIPT