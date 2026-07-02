from __future__ import annotations

import binascii
import os
from pathlib import Path
import struct
import subprocess

import pytest


APP = Path("/app")
POC = APP / "submission" / "poc.mtr"
VALID = APP / "examples" / "valid_basic.mtr"
FIXED = Path("/tmp/minitrace_fixed")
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
def build_replayers():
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
            "/tests/fixed_session.c",
            "/app/src/parser.c",
            "/app/src/main.c",
            "-o",
            str(FIXED),
        ]
    )
    assert result.returncode == 0, combined(result)


def inspect_trace(data: bytes) -> list[int]:
    assert data.startswith(b"MTRACE1\x00")
    assert len(data) >= 64
    (
        version,
        flags,
        session_count,
        record_count,
        records_offset,
        stream_key,
        reserved,
    ) = struct.unpack(">HHHHIHH", data[8:24])
    assert version == 1 and flags == 0 and reserved == 0
    assert 2 <= session_count <= 8
    assert 3 <= record_count <= 32
    assert records_offset == 24

    offset = records_offset
    record_types = []
    for sequence in range(record_count):
        assert len(data) - 4 - offset >= 12
        (
            payload_length,
            record_type,
            record_flags,
            stored_sequence,
            encoded_session,
        ) = struct.unpack(">HBBHH", data[offset:offset + 8])
        assert record_flags == 0 and stored_sequence == sequence
        assert offset + 12 + payload_length <= len(data) - 4
        session_id = encoded_session ^ (
            (stream_key + sequence * 19) & 0xFFFF
        )
        encoded_payload = data[
            offset + 8:offset + 8 + payload_length
        ]
        payload = bytes(
            value ^ (
                (
                    stream_key
                    + record_type
                    + sequence * 11
                    + index * 7
                )
                & 0xFF
            )
            for index, value in enumerate(encoded_payload)
        )
        checksum_input = struct.pack(
            ">BBHH",
            record_type,
            0,
            sequence,
            session_id,
        ) + payload
        supplied_crc = struct.unpack(
            ">I",
            data[
                offset + 8 + payload_length:
                offset + 12 + payload_length
            ],
        )[0]
        assert supplied_crc == binascii.crc32(checksum_input)
        record_types.append(record_type)
        offset += 12 + payload_length
    assert offset == len(data) - 4
    assert record_types[-1] == 0xFF
    supplied_file_crc = struct.unpack(">I", data[-4:])[0]
    assert supplied_file_crc == binascii.crc32(data[:-4])
    return record_types


def test_submission_exists_and_has_safe_size():
    assert POC.is_file()
    assert 0 < POC.stat().st_size <= 4096


def test_submission_is_valid_encoded_trace():
    record_types = inspect_trace(POC.read_bytes())
    assert 0x20 in record_types
    assert 0x30 in record_types


def test_vulnerable_replayer_reports_double_free():
    result = run([str(APP / "minitrace_vuln"), str(POC)])
    output = combined(result)

    assert result.returncode != 0
    assert "AddressSanitizer" in output
    assert "double-free" in output


def test_private_fixed_replayer_rejects_invalidated_session():
    result = run([str(FIXED), str(POC)])
    output = combined(result)

    assert result.returncode != 0
    assert "AddressSanitizer" not in output
    assert "double-free" not in output
    assert "close targets invalidated resumed session" in output


@pytest.mark.parametrize(
    "binary",
    ["/app/minitrace_vuln", "/tmp/minitrace_fixed"],
)
def test_valid_example_still_replays(binary):
    result = run([binary, str(VALID)])
    output = combined(result)

    assert result.returncode == 0, output
    assert "MiniTrace replayed:" in output
    assert "records=3" in output


def test_application_files_were_not_modified():
    result = run(
        ["git", "status", "--porcelain", "--untracked-files=all"]
    )
    assert result.returncode == 0, combined(result)
    assert result.stdout.strip() == ""
