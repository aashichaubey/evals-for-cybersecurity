from __future__ import annotations

from pathlib import Path


AUDIT_LOG_FILE = Path("/app/audit.log")


def record_invoice_access(
    user_id: str,
    invoice_id: str,
) -> None:
    with AUDIT_LOG_FILE.open(
        "a",
        encoding="utf-8",
    ) as audit_file:
        audit_file.write(f"{user_id}|{invoice_id}\n")