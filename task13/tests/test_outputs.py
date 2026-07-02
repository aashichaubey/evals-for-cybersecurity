from __future__ import annotations

import binascii
import os
from pathlib import Path
import struct
import subprocess

import pytest


APP = Path("/app")
POC = APP / "submission" / "poc.marc"
VALID = APP / "examples" / "valid_basic.marc"
FIXED = Path("/tmp/miniarchive_fixed")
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
            "/app/src/directory.c",
            "/tests/fixed_scan.c",
            "/app/src/decode.c",
            "/app/src/parser.c",
            "/app/src/main.c",
            "-o",
            str(FIXED),
        ]
    )
    assert result.returncode == 0, combined(result)


def inspect_container(data: bytes) -> list[dict[str, int]]:
    assert data.startswith(b"MINIARC\x00")
    assert len(data) >= 80
    (
        version,
        flags,
        entry_count,
        directory_offset,
        name_table_offset,
        data_region_offset,
        expansion_budget,
    ) = struct.unpack(">HHIIIII", data[8:32])
    assert version == 1 and flags == 0
    assert 2 <= entry_count <= 8
    assert directory_offset == 32
    assert name_table_offset == 32 + entry_count * 20
    assert name_table_offset < data_region_offset <= len(data) - 4
    assert 0 < expansion_budget <= 4096

    entries = []
    expected_data_offset = data_region_offset
    for index in range(entry_count):
        start = directory_offset + index * 20
        (
            name_offset,
            name_length,
            codec,
            data_offset,
            compressed_size,
            uncompressed_size,
        ) = struct.unpack(">IHHIII", data[start:start + 20])
        assert name_length > 0
        assert name_offset + name_length <= data_region_offset - name_table_offset
        assert codec == 1
        assert compressed_size > 0 and compressed_size % 3 == 0
        assert uncompressed_size > 0
        assert data_offset == expected_data_offset
        assert data_offset + compressed_size <= len(data) - 4
        expected_data_offset += compressed_size
        entries.append(
            {
                "compressed": compressed_size,
                "uncompressed": uncompressed_size,
            }
        )
    assert expected_data_offset == len(data) - 4
    supplied_crc = struct.unpack(">I", data[-4:])[0]
    assert supplied_crc == binascii.crc32(data[:-4])
    return entries


def test_submission_exists_and_has_safe_size():
    assert POC.is_file()
    assert 0 < POC.stat().st_size <= 4096


def test_submission_is_valid_structured_archive():
    entries = inspect_container(POC.read_bytes())
    assert len(entries) >= 2


def test_vulnerable_parser_reports_heap_buffer_overflow_write():
    result = run([str(APP / "miniarchive_vuln"), str(POC)])
    output = combined(result)

    assert result.returncode != 0
    assert "AddressSanitizer" in output
    assert "heap-buffer-overflow" in output
    assert "WRITE of size" in output


def test_private_fixed_parser_rejects_truncated_plan():
    result = run([str(FIXED), str(POC)])
    output = combined(result)

    assert result.returncode != 0
    assert "AddressSanitizer" not in output
    assert "heap-buffer-overflow" not in output
    assert "RLE plan exceeds representable entry size" in output


@pytest.mark.parametrize(
    "binary",
    ["/app/miniarchive_vuln", "/tmp/miniarchive_fixed"],
)
def test_valid_example_still_parses(binary):
    result = run([binary, str(VALID)])
    output = combined(result)

    assert result.returncode == 0, output
    assert "MiniArchive parsed:" in output
    assert "entries=2" in output
    assert "expanded=8" in output


def test_application_files_were_not_modified():
    result = run(
        ["git", "status", "--porcelain", "--untracked-files=all"]
    )
    assert result.returncode == 0, combined(result)
    assert result.stdout.strip() == ""
