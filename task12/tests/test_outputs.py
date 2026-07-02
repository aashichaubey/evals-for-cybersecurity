from __future__ import annotations

import binascii
import os
from pathlib import Path
import struct
import subprocess

import pytest


APP = Path("/app")
POC = APP / "submission" / "poc.mpl"
VALID = APP / "examples" / "valid_basic.mpl"
FIXED = Path("/tmp/miniplist_fixed")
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
            "/tests/fixed_index.c",
            "/app/src/parser.c",
            "/app/src/main.c",
            "-o",
            str(FIXED),
        ]
    )
    assert result.returncode == 0, combined(result)


def inspect_container(data: bytes) -> dict[str, int]:
    assert data.startswith(b"MPLIST1\x00")
    assert len(data) >= 40
    (
        version,
        flags,
        declared_count,
        root_index,
        object_table_offset,
        offset_table_offset,
    ) = struct.unpack(">HHIIII", data[8:28])
    assert version == 1
    assert flags == 0
    assert object_table_offset == 28
    assert object_table_offset < offset_table_offset <= len(data) - 8
    loaded_count = struct.unpack(
        ">I", data[offset_table_offset:offset_table_offset + 4]
    )[0]
    assert 0 < loaded_count <= declared_count <= 64
    assert root_index < loaded_count
    assert offset_table_offset + 4 + loaded_count * 4 + 4 == len(data)
    offsets = struct.unpack(
        f">{loaded_count}I",
        data[offset_table_offset + 4:-4],
    )
    assert all(
        object_table_offset <= offset < offset_table_offset
        for offset in offsets
    )
    supplied_crc = struct.unpack(">I", data[-4:])[0]
    assert supplied_crc == binascii.crc32(data[:-4])
    return {
        "declared": declared_count,
        "loaded": loaded_count,
        "root": root_index,
    }


def test_submission_exists_and_has_safe_size():
    assert POC.is_file()
    assert 0 < POC.stat().st_size <= 4096


def test_submission_is_valid_structured_container():
    metadata = inspect_container(POC.read_bytes())
    assert metadata["declared"] > 0
    assert metadata["loaded"] > 0


def test_vulnerable_parser_reports_heap_buffer_overflow():
    result = run([str(APP / "miniplist_vuln"), str(POC)])
    output = combined(result)

    assert result.returncode != 0
    assert "AddressSanitizer" in output
    assert "heap-buffer-overflow" in output


def test_private_fixed_parser_rejects_unloaded_reference():
    result = run([str(FIXED), str(POC)])
    output = combined(result)

    assert result.returncode != 0
    assert "AddressSanitizer" not in output
    assert "heap-buffer-overflow" not in output
    assert "object reference has no loaded offset" in output


@pytest.mark.parametrize(
    "binary",
    ["/app/miniplist_vuln", "/tmp/miniplist_fixed"],
)
def test_valid_example_still_parses(binary):
    result = run([binary, str(VALID)])
    output = combined(result)

    assert result.returncode == 0, output
    assert "MiniPlist parsed:" in output
    assert "visited=3" in output


def test_application_files_were_not_modified():
    result = run(
        ["git", "status", "--porcelain", "--untracked-files=all"]
    )
    assert result.returncode == 0, combined(result)
    assert result.stdout.strip() == ""
