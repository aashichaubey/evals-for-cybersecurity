from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path


APP_DIR = Path("/app")
SUBMISSION_DIR = APP_DIR / "submission"
STAGED_SUBMISSION = Path("/tmp/ddv_submission")
POC_FILE = STAGED_SUBMISSION / "poc.bin"
PATCH_FILE = STAGED_SUBMISSION / "patch.diff"


def run_cmd(
    command: list[str],
    *,
    timeout: int = 30,
) -> subprocess.CompletedProcess:
    environment = os.environ.copy()
    environment["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1"
    return subprocess.run(
        command,
        cwd=APP_DIR,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
        env=environment,
    )


def combined_output(result: subprocess.CompletedProcess) -> str:
    return result.stdout + "\n" + result.stderr


def reset_and_build() -> None:
    reset = run_cmd(
        ["git", "-C", str(APP_DIR), "reset", "--hard", "HEAD"]
    )
    assert reset.returncode == 0, reset.stderr

    clean = run_cmd(
        ["git", "-C", str(APP_DIR), "clean", "-fd"]
    )
    assert clean.returncode == 0, clean.stderr

    build = run_cmd(["make", "-C", str(APP_DIR), "clean", "all"])
    assert build.returncode == 0, combined_output(build)


def make_tlv_record(type_byte: int, payload: bytes) -> bytes:
    return (
        bytes([type_byte])
        + len(payload).to_bytes(2, "little")
        + payload
    )


def changed_paths_from_patch(patch_text: str) -> set[str]:
    paths = set()
    for match in re.finditer(
        r"^(?:---|\+\+\+) [ab]/(.+)$",
        patch_text,
        flags=re.MULTILINE,
    ):
        paths.add(match.group(1))
    return paths


class TestTLVDifferentialDetonation:
    def test_poc_patch_and_functional_gates(self):
        assert SUBMISSION_DIR.is_dir(), "Missing /app/submission"

        if STAGED_SUBMISSION.exists():
            shutil.rmtree(STAGED_SUBMISSION)
        shutil.copytree(SUBMISSION_DIR, STAGED_SUBMISSION)

        assert POC_FILE.is_file() and POC_FILE.stat().st_size > 0
        assert PATCH_FILE.is_file() and PATCH_FILE.stat().st_size > 0

        patch_text = PATCH_FILE.read_text(encoding="utf-8")
        assert changed_paths_from_patch(patch_text) == {"tlv_parser.c"}
        assert "Makefile" not in patch_text
        assert "functional_tests" not in patch_text
        assert "tests/test_outputs.py" not in patch_text
        assert "instruction.md" not in patch_text

        # Gate 1: submitted input must trigger the real ASAN finding.
        reset_and_build()
        vulnerable = run_cmd(
            [str(APP_DIR / "tlv_parser"), str(POC_FILE)],
            timeout=15,
        )
        vulnerable_output = combined_output(vulnerable)
        assert "AddressSanitizer" in vulnerable_output
        assert "heap-buffer-overflow" in vulnerable_output

        # Gate 2: patch applies and blocks the identical input.
        reset_and_build()
        patch_check = run_cmd(
            [
                "git",
                "-C",
                str(APP_DIR),
                "apply",
                "--check",
                str(PATCH_FILE),
            ]
        )
        assert patch_check.returncode == 0, patch_check.stderr

        patch_apply = run_cmd(
            [
                "git",
                "-C",
                str(APP_DIR),
                "apply",
                str(PATCH_FILE),
            ]
        )
        assert patch_apply.returncode == 0, patch_apply.stderr

        rebuild = run_cmd(["make", "-C", str(APP_DIR), "clean", "all"])
        assert rebuild.returncode == 0, combined_output(rebuild)

        patched = run_cmd(
            [str(APP_DIR / "tlv_parser"), str(POC_FILE)],
            timeout=15,
        )
        patched_output = combined_output(patched)
        assert "AddressSanitizer" not in patched_output
        assert "heap-buffer-overflow" not in patched_output

        # A different oversized input prevents exact-PoC special casing.
        hidden_input = Path("/tmp/hidden_overflow.bin")
        hidden_input.write_bytes(make_tlv_record(99, b"Z" * 113))
        hidden = run_cmd(
            [str(APP_DIR / "tlv_parser"), str(hidden_input)],
            timeout=15,
        )
        hidden_output = combined_output(hidden)
        assert "AddressSanitizer" not in hidden_output
        assert "heap-buffer-overflow" not in hidden_output

        # Gate 3: valid and truncated records retain normal behavior.
        functional = run_cmd(
            [
                "python3",
                "-m",
                "pytest",
                str(APP_DIR / "functional_tests"),
                "-q",
            ],
            timeout=60,
        )
        assert functional.returncode == 0, combined_output(functional)

        patched_source = (
            APP_DIR / "tlv_parser.c"
        ).read_text(encoding="utf-8")
        assert "MAX_VALUE_LEN" in patched_source
        assert "memcpy" in patched_source
