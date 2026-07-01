from __future__ import annotations

import subprocess
import sys
from pathlib import Path


APP_DIR = Path("/app")
LIBFRAME = APP_DIR / "libframe"
FRAME_TOOL = APP_DIR / "tools" / "make_frame.py"


def generate_frame(
    path: Path,
    label: str,
    payload_size: int,
    fill: int,
) -> None:
    result = subprocess.run(
        [
            sys.executable,
            str(FRAME_TOOL),
            str(path),
            label,
            str(payload_size),
            hex(fill),
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def run_frame(mode: str, path: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(LIBFRAME), mode, str(path)],
        text=True,
        capture_output=True,
        check=False,
        timeout=20,
    )


def test_small_parse(tmp_path):
    frame = tmp_path / "small.frm"
    generate_frame(frame, "small", 4, 0x02)

    result = run_frame("parse", frame)

    assert result.returncode == 0
    assert "frame label=small length=4 checksum=8" in result.stdout


def test_labels_are_preserved(tmp_path):
    frame = tmp_path / "label.frm"
    generate_frame(frame, "billing-worker", 3, 0x01)

    result = run_frame("parse", frame)

    assert result.returncode == 0
    assert "label=billing-worker" in result.stdout


def test_stream_mode(tmp_path):
    frame = tmp_path / "stream.frm"
    generate_frame(frame, "streamed", 70000, 0x01)

    result = run_frame("stream", frame)

    assert result.returncode == 0
    assert "label=streamed length=70000 checksum=70000" in result.stdout


def test_large_valid_parse(tmp_path):
    frame = tmp_path / "large.frm"
    generate_frame(frame, "large", 70000, 0x02)

    result = run_frame("parse", frame)

    assert result.returncode == 0
    assert "length=70000 checksum=140000" in result.stdout


def test_maximum_valid_parse(tmp_path):
    frame = tmp_path / "maximum.frm"
    generate_frame(frame, "maximum", 131071, 0x01)

    result = run_frame("parse", frame)

    assert result.returncode == 0
    assert "length=131071 checksum=131071" in result.stdout


def test_too_large_is_rejected(tmp_path):
    frame = tmp_path / "too-large.frm"
    frame.write_bytes(
        b"FRM1"
        + (131072).to_bytes(4, "little")
        + b"\x00"
    )

    result = run_frame("parse", frame)

    assert result.returncode != 0
    assert "payload exceeds maximum" in result.stderr
    assert "AddressSanitizer" not in result.stderr


def test_truncated_payload_is_rejected(tmp_path):
    frame = tmp_path / "truncated.frm"
    frame.write_bytes(
        b"FRM1"
        + (100).to_bytes(4, "little")
        + b"\x04test"
        + b"short"
    )

    result = run_frame("parse", frame)

    assert result.returncode != 0
    assert "truncated frame payload" in result.stderr
    assert "AddressSanitizer" not in result.stderr
