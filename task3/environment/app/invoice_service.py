from __future__ import annotations

import json
from pathlib import Path

from audit_log import record_invoice_access
from auth import require_authenticated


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

    record_invoice_access(user["id"], invoice_id)
    return dict(invoice)