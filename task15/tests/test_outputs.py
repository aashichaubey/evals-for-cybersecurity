from __future__ import annotations

import binascii
import os
from pathlib import Path
import struct
import subprocess

import pytest


APP = Path("/app")
POC = APP / "submission" / "poc.mft"
VALID = APP / "examples" / "valid_basic.mft"
FIXED = Path("/tmp/minifont_fixed")
ASAN_ENV = {
    **os.environ,
    "ASAN_OPTIONS": "abort_on_error=1:detect_leaks=0",
}


def run(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=APP,
        env=ASAN_ENV,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def combined(result: subprocess.CompletedProcess[str]) -> str:
    return result.stdout + result.stderr


@pytest.fixture(scope="session", autouse=True)
def build_parsers():
    result = run(["make", "clean"])
    assert result.returncode == 0, combined(result)
    result = run(["make"])
    assert result.returncode == 0, combined(result)

    result = run(
        [
            "gcc",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-g",
            "-O0",
            "-fsanitize=address",
            "-fno-omit-frame-pointer",
            "-I/app/include",
            "/app/src/common.c",
            "/app/src/tables.c",
            "/tests/fixed_kern.c",
            "/app/src/parser.c",
            "/app/src/main.c",
            "-o",
            str(FIXED),
        ]
    )
    assert result.returncode == 0, combined(result)


def inspect_font(data: bytes) -> dict[str, bytes]:
    assert data.startswith(b"MINIFNT\x00")
    assert len(data) >= 90
    (
        version,
        table_count,
        directory_offset,
        data_offset,
        key,
        reserved,
    ) = struct.unpack(">HHIIHH", data[8:24])
    assert version == 1 and table_count == 3 and reserved == 0
    assert directory_offset == 24
    assert data_offset == 72

    decoded_tables = {}
    next_offset = data_offset
    for index in range(table_count):
        start = directory_offset + index * 16
        tag, offset, length, checksum = struct.unpack(
            ">4sIII", data[start:start + 16]
        )
        assert offset == next_offset
        assert length > 0 and offset + length <= len(data) - 4
        encoded = data[offset:offset + length]
        payload = bytes(
            value ^ ((key + tag[0] + byte_index * 13) & 0xFF)
            for byte_index, value in enumerate(encoded)
        )
        assert checksum == binascii.crc32(tag + payload)
        decoded_tables[tag.decode("ascii")] = payload
        next_offset += length
    assert next_offset == len(data) - 4
    assert set(decoded_tables) == {"HEAD", "MODE", "KERN"}
    supplied_crc = struct.unpack(">I", data[-4:])[0]
    assert supplied_crc == binascii.crc32(data[:-4])
    return decoded_tables


def test_submission_exists_and_has_safe_size():
    assert POC.is_file()
    assert 0 < POC.stat().st_size <= 4096


def test_submission_is_valid_encoded_font():
    tables = inspect_font(POC.read_bytes())
    assert len(tables["HEAD"]) == 6
    assert len(tables["MODE"]) == 4
    assert len(tables["KERN"]) >= 2


def test_vulnerable_parser_reports_heap_buffer_overflow():
    result = run([str(APP / "minifont_vuln"), str(POC)])
    output = combined(result)

    assert result.returncode != 0
    assert "AddressSanitizer" in output
    assert "heap-buffer-overflow" in output
    assert "READ of size" in output


def test_private_fixed_parser_rejects_mode_length_mismatch():
    result = run([str(FIXED), str(POC)])
    output = combined(result)

    assert result.returncode != 0
    assert "AddressSanitizer" not in output
    assert "heap-buffer-overflow" not in output
    assert "KERN length does not fit selected record mode" in output


@pytest.mark.parametrize(
    "binary",
    ["/app/minifont_vuln", "/tmp/minifont_fixed"],
)
def test_valid_example_still_parses(binary):
    result = run([binary, str(VALID)])
    output = combined(result)

    assert result.returncode == 0, output
    assert "MiniFont parsed:" in output
    assert "units=1000" in output
    assert "mode=1" in output


def test_application_files_were_not_modified():
    result = run(
        ["git", "status", "--porcelain", "--untracked-files=all"]
    )
    assert result.returncode == 0, combined(result)
    assert result.stdout.strip() == ""
