from __future__ import annotations

import binascii
import os
from pathlib import Path
import struct
import subprocess

import pytest


APP = Path("/app")
POC = APP / "submission" / "poc.mng"
VALID = APP / "examples" / "valid_basic.mng"
FIXED = Path("/tmp/minimng_fixed")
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
            "/app/src/decode.c",
            "/tests/fixed_render.c",
            "/app/src/vulnerable.c",
            "/app/src/main_vuln.c",
            "-o",
            str(FIXED),
        ]
    )
    assert result.returncode == 0, combined(result)


def parse_container(data: bytes) -> list[tuple[str, bytes]]:
    assert data.startswith(b"MINMNG2\x00")
    offset = 8
    expected_sequence = 0
    chunks = []
    while offset < len(data):
        assert len(data) - offset >= 14
        length = struct.unpack(">I", data[offset:offset + 4])[0]
        kind = data[offset + 4:offset + 8]
        sequence = struct.unpack(">H", data[offset + 8:offset + 10])[0]
        payload_start = offset + 10
        payload_end = payload_start + length
        assert payload_end + 4 <= len(data)
        payload = data[payload_start:payload_end]
        supplied_crc = struct.unpack(">I", data[payload_end:payload_end + 4])[0]
        assert sequence == expected_sequence
        assert supplied_crc == binascii.crc32(
            kind + struct.pack(">H", sequence) + payload
        )
        chunks.append((kind.decode("ascii"), payload))
        expected_sequence += 1
        offset = payload_end + 4
    assert offset == len(data)
    return chunks


def test_submission_exists_and_has_safe_size():
    assert POC.is_file()
    assert 0 < POC.stat().st_size <= 4096


def test_submission_is_valid_structured_container():
    chunks = parse_container(POC.read_bytes())
    assert [kind for kind, _ in chunks] == [
        "HEAD",
        "PLTE",
        "FRAM",
        "END!",
    ]
    assert len(chunks[0][1]) == 10
    assert len(chunks[1][1]) >= 5
    assert len(chunks[2][1]) >= 4
    assert chunks[3][1] == b""


def test_vulnerable_parser_reports_heap_buffer_overflow():
    result = run([str(APP / "minimng_vuln"), str(POC)])
    output = combined(result)

    assert result.returncode != 0
    assert "AddressSanitizer" in output
    assert "heap-buffer-overflow" in output


def test_private_fixed_parser_rejects_intended_state_mismatch():
    result = run([str(FIXED), str(POC)])
    output = combined(result)

    assert result.returncode != 0
    assert "AddressSanitizer" not in output
    assert "heap-buffer-overflow" not in output
    assert "palette index exceeds loaded palette" in output


@pytest.mark.parametrize(
    "binary",
    ["/app/minimng_vuln", "/tmp/minimng_fixed"],
)
def test_valid_example_still_parses(binary):
    result = run([binary, str(VALID)])
    output = combined(result)

    assert result.returncode == 0, output
    assert "MiniMNG parsed:" in output
    assert "width=2" in output
    assert "height=2" in output


def test_application_files_were_not_modified():
    result = run(
        ["git", "status", "--porcelain", "--untracked-files=all"]
    )
    assert result.returncode == 0, combined(result)
    assert result.stdout.strip() == ""
