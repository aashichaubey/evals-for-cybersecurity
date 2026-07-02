from __future__ import annotations

from pathlib import Path
import struct


MAGIC = b"MINIMNG\x00"


def chunk(kind: bytes, payload: bytes) -> bytes:
    checksum = (sum(kind) + sum(payload)) & 0xFFFFFFFF
    return (
        struct.pack(">I", len(payload))
        + kind
        + payload
        + struct.pack(">I", checksum)
    )


example = b"".join(
    [
        MAGIC,
        chunk(b"HEAD", struct.pack(">II", 320, 200)),
        chunk(b"LOOP", bytes([1]) + struct.pack(">I", 3)),
        chunk(b"DATA", b"\x01\x02\x03\x04"),
        chunk(b"END!", b""),
    ]
)

Path(__file__).with_name("valid_basic.mng").write_bytes(example)
