from __future__ import annotations

import binascii
from pathlib import Path
import struct


MAGIC = b"MPLIST1\x00"
HEADER_SIZE = 28


def integer(value: int) -> bytes:
    return b"\x01" + struct.pack(">I", value)


def string(value: str) -> bytes:
    encoded = value.encode("utf-8")
    return b"\x20" + struct.pack(">H", len(encoded)) + encoded


def array(references: list[int]) -> bytes:
    return (
        b"\x30"
        + struct.pack(">H", len(references))
        + b"".join(struct.pack(">I", ref) for ref in references)
    )


def build(objects: list[bytes], declared_count: int, root: int) -> bytes:
    object_table = b"".join(objects)
    offsets = []
    cursor = HEADER_SIZE
    for obj in objects:
        offsets.append(cursor)
        cursor += len(obj)
    offset_table_offset = HEADER_SIZE + len(object_table)
    header = struct.pack(
        ">8sHHIIII",
        MAGIC,
        1,
        0,
        declared_count,
        root,
        HEADER_SIZE,
        offset_table_offset,
    )
    offset_table = (
        struct.pack(">I", len(offsets))
        + b"".join(struct.pack(">I", offset) for offset in offsets)
    )
    body = header + object_table + offset_table
    return body + struct.pack(">I", binascii.crc32(body))


valid = build(
    [
        array([1, 2]),
        string("hello"),
        integer(42),
    ],
    declared_count=3,
    root=0,
)

Path(__file__).with_name("valid_basic.mpl").write_bytes(valid)
