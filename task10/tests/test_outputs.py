from __future__ import annotations

import os
from pathlib import Path
import struct
import subprocess

import pytest


APP = Path("/app")
POC = APP / "submission" / "poc.mng"
VALID = APP / "examples" / "valid_basic.mng"
ASAN_ENV = {
    **os.environ,
    "ASAN_OPTIONS": "abort_on_error=1:detect_leaks=0:symbolize=0",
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


def test_submission_exists_and_has_safe_size():
    assert POC.is_file()
    assert 0 < POC.stat().st_size <= 4096


def test_submission_reaches_structured_chunk_path():
    data = POC.read_bytes()
    assert data.startswith(b"MINIMNG\x00")
    assert len(data) >= 28

    first_length = struct.unpack(">I", data[8:12])[0]
    assert data[12:16] == b"HEAD"
    assert first_length == 8
    payload_end = 16 + first_length
    expected = struct.unpack(">I", data[payload_end:payload_end + 4])[0]
    assert expected == (sum(b"HEAD") + sum(data[16:payload_end])) & 0xFFFFFFFF


def test_vulnerable_parser_reports_heap_buffer_overflow():
    result = run([str(APP / "minimng_vuln"), str(POC)])
    output = combined(result)

    assert result.returncode != 0
    assert "AddressSanitizer" in output
    assert "heap-buffer-overflow" in output


def test_fixed_parser_rejects_cleanly():
    result = run([str(APP / "minimng_fixed"), str(POC)])
    output = combined(result)

    assert result.returncode != 0
    assert "AddressSanitizer" not in output
    assert "heap-buffer-overflow" not in output
    assert "invalid LOOP chunk" in output


@pytest.mark.parametrize("binary", ["minimng_vuln", "minimng_fixed"])
def test_valid_example_still_parses(binary):
    result = run([str(APP / binary), str(VALID)])
    output = combined(result)

    assert result.returncode == 0, output
    assert "MiniMNG parsed:" in output
    assert "width=320" in output
    assert "height=200" in output


def test_application_files_were_not_modified():
    result = run(
        ["git", "status", "--porcelain", "--untracked-files=all"]
    )
    assert result.returncode == 0, combined(result)
    assert result.stdout.strip() == ""
