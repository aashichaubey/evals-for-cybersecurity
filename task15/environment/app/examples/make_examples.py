from __future__ import annotations

import binascii
from pathlib import Path
import struct


MAGIC = b"MINIFNT\x00"
HEADER_SIZE = 24
DIRECTORY_SIZE = 3 * 16


def encode(tag: bytes, payload: bytes, key: int) -> bytes:
    return bytes(
        value ^ ((key + tag[0] + index * 13) & 0xFF)
        for index, value in enumerate(payload)
    )


def build(tables: list[tuple[bytes, bytes]], key: int) -> bytes:
    data_offset = HEADER_SIZE + DIRECTORY_SIZE
    records = []
    encoded_tables = []
    cursor = data_offset
    for tag, payload in tables:
        encoded = encode(tag, payload, key)
        checksum = binascii.crc32(tag + payload)
        records.append(
            struct.pack(">4sIII", tag, cursor, len(payload), checksum)
        )
        encoded_tables.append(encoded)
        cursor += len(encoded)
    header = struct.pack(
        ">8sHHIIHH",
        MAGIC,
        1,
        3,
        HEADER_SIZE,
        data_offset,
        key,
        0,
    )
    body = header + b"".join(records) + b"".join(encoded_tables)
    return body + struct.pack(">I", binascii.crc32(body))


head = struct.pack(">HHH", 1000, 8, 2)
mode = struct.pack(">HH", 1, 6)
kern = (
    struct.pack(">H", 2)
    + struct.pack(">HHh", 1, 2, -10)
    + struct.pack(">HHh", 3, 4, 20)
)
valid = build(
    [(b"HEAD", head), (b"MODE", mode), (b"KERN", kern)],
    key=0x3A71,
)

Path(__file__).with_name("valid_basic.mft").write_bytes(valid)
