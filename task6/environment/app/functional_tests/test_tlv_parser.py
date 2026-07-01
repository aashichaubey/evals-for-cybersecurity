from __future__ import annotations

import subprocess
from pathlib import Path


PARSER = Path("/app/tlv_parser")


def make_record(type_byte: int, payload: bytes) -> bytes:
    return (
        bytes([type_byte])
        + len(payload).to_bytes(2, "little")
        + payload
    )


def run_parser(path: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(PARSER), str(path)],
        text=True,
        capture_output=True,
        check=False,
        timeout=10,
    )


def test_valid_single_record(tmp_path):
    path = tmp_path / "single.bin"
    path.write_bytes(make_record(7, b"ABC"))

    result = run_parser(path)

    assert result.returncode == 0
    assert "record 0: type=7 length=3 checksum=198" in result.stdout
    assert result.stdout.rstrip().endswith("records=1")


def test_valid_multiple_records(tmp_path):
    path = tmp_path / "multiple.bin"
    path.write_bytes(
        make_record(1, b"\x01\x02")
        + make_record(2, b"\x05")
    )

    result = run_parser(path)

    assert result.returncode == 0
    assert "record 0: type=1 length=2 checksum=3" in result.stdout
    assert "record 1: type=2 length=1 checksum=5" in result.stdout
    assert result.stdout.rstrip().endswith("records=2")


def test_valid_maximum_payload(tmp_path):
    path = tmp_path / "maximum.bin"
    path.write_bytes(make_record(9, b"\x01" * 64))

    result = run_parser(path)

    assert result.returncode == 0
    assert "record 0: type=9 length=64 checksum=64" in result.stdout
    assert result.stdout.rstrip().endswith("records=1")


def test_truncated_payload_fails(tmp_path):
    path = tmp_path / "truncated.bin"
    path.write_bytes(
        bytes([3])
        + (10).to_bytes(2, "little")
        + b"short"
    )

    result = run_parser(path)

    assert result.returncode != 0
    assert "truncated TLV payload" in result.stderr
