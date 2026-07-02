from __future__ import annotations

import binascii
from pathlib import Path
import struct


MAGIC = b"MTRACE1\x00"
HEADER_SIZE = 24


def record(
    record_type: int,
    session_id: int,
    payload: bytes,
    sequence: int,
    key: int,
) -> bytes:
    encoded_session = session_id ^ ((key + sequence * 19) & 0xFFFF)
    encoded_payload = bytes(
        value ^ (
            (key + record_type + sequence * 11 + index * 7) & 0xFF
        )
        for index, value in enumerate(payload)
    )
    checksum_input = struct.pack(
        ">BBHH", record_type, 0, sequence, session_id
    ) + payload
    checksum = binascii.crc32(checksum_input)
    return (
        struct.pack(
            ">HBBHH",
            len(payload),
            record_type,
            0,
            sequence,
            encoded_session,
        )
        + encoded_payload
        + struct.pack(">I", checksum)
    )


def build(records: list[tuple[int, int, bytes]], key: int) -> bytes:
    encoded_records = b"".join(
        record(*item, sequence, key)
        for sequence, item in enumerate(records)
    )
    header = struct.pack(
        ">8sHHHHIHH",
        MAGIC,
        1,
        0,
        4,
        len(records),
        HEADER_SIZE,
        key,
        0,
    )
    body = header + encoded_records
    return body + struct.pack(">I", binascii.crc32(body))


valid = build(
    [
        (0x10, 0, struct.pack(">H", 16)),
        (0x40, 0, b""),
        (0xFF, 0, b""),
    ],
    key=0x4D21,
)

Path(__file__).with_name("valid_basic.mtr").write_bytes(valid)
