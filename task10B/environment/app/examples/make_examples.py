from __future__ import annotations

import binascii
from pathlib import Path
import struct


MAGIC = b"MINMNG2\x00"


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


head = struct.pack(">HHHI", 2, 2, 2, 1)
palette = struct.pack(">H", 2) + b"\xff\x00\x00\x00\xff\x00"
bytecode = b"\x10" + struct.pack(">HHH", 0, 0, 1) + b"\xff"
frame = struct.pack(">H", len(bytecode)) + rle(bytecode)

example = b"".join(
    [
        MAGIC,
        chunk(0, b"HEAD", head),
        chunk(1, b"PLTE", palette),
        chunk(2, b"FRAM", frame),
        chunk(3, b"END!", b""),
    ]
)

Path(__file__).with_name("valid_basic.mng").write_bytes(example)
