from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path


APP_DIR = Path("/app")
SUBMITTED_PATCH = APP_DIR / "submission" / "patch.diff"
STAGED_PATCH = Path("/tmp/patch.diff")
MAX_FRAME_PAYLOAD = 131071


def run_cmd(
    command: list[str],
    *,
    cwd: Path = APP_DIR,
    timeout: int = 60,
) -> subprocess.CompletedProcess:
    environment = os.environ.copy()
    environment["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1"
    return subprocess.run(
        command,
        cwd=cwd,
        text=True,
        capture_output=True,
        check=False,
        timeout=timeout,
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

    build = run_cmd(["make", "clean", "all"])
    assert build.returncode == 0, combined_output(build)


def make_frame(
    path: Path,
    payload_len: int,
    *,
    label: str = "hidden",
    fill: bytes = b"A",
    actual_payload_len: int | None = None,
) -> None:
    encoded_label = label.encode("utf-8")
    if actual_payload_len is None:
        actual_payload_len = payload_len

    path.write_bytes(
        b"FRM1"
        + payload_len.to_bytes(4, "little")
        + bytes([len(encoded_label)])
        + encoded_label
        + fill * actual_payload_len
    )


def run_libframe(mode: str, path: Path) -> subprocess.CompletedProcess:
    return run_cmd(
        [str(APP_DIR / "libframe"), mode, str(path)],
        timeout=30,
    )


def changed_paths(patch_text: str) -> set[str]:
    paths = set()
    for match in re.finditer(
        r"^(?:---|\+\+\+) [ab]/(.+)$",
        patch_text,
        flags=re.MULTILINE,
    ):
        paths.add(match.group(1))
    return paths


class TestLibframePatch:
    def test_private_detonation_and_regression_gates(self):
        assert SUBMITTED_PATCH.is_file(), (
            "Missing /app/submission/patch.diff"
        )
        assert SUBMITTED_PATCH.stat().st_size > 0
        shutil.copyfile(SUBMITTED_PATCH, STAGED_PATCH)

        patch_text = STAGED_PATCH.read_text(encoding="utf-8")
        paths = changed_paths(patch_text)
        assert paths
        assert any(
            path.startswith("src/") or path.startswith("include/")
            for path in paths
        )
        forbidden = {
            "Makefile",
            "functional_tests",
            "tests/test_outputs.py",
            "instruction.md",
        }
        assert not any(
            marker in patch_text for marker in forbidden
        )

        private_frames = {
            66000: Path("/tmp/private_66000.frm"),
            70000: Path("/tmp/private_70000.frm"),
            131071: Path("/tmp/private_131071.frm"),
        }
        for length, path in private_frames.items():
            make_frame(path, length)

        # Gate 0: verify that the committed base really detonates.
        reset_and_build()
        for length in (66000, 70000):
            vulnerable = run_libframe(
                "parse",
                private_frames[length],
            )
            output = combined_output(vulnerable)
            assert "AddressSanitizer" in output
            assert "heap-buffer-overflow" in output

        # Gate 1: apply the submitted patch to a clean base.
        reset_and_build()
        patch_check = run_cmd(
            [
                "git",
                "-C",
                str(APP_DIR),
                "apply",
                "--check",
                str(STAGED_PATCH),
            ]
        )
        assert patch_check.returncode == 0, patch_check.stderr

        patch_apply = run_cmd(
            [
                "git",
                "-C",
                str(APP_DIR),
                "apply",
                str(STAGED_PATCH),
            ]
        )
        assert patch_apply.returncode == 0, patch_apply.stderr

        rebuild = run_cmd(["make", "clean", "all"])
        assert rebuild.returncode == 0, combined_output(rebuild)

        # Gate 2: all private valid large frames must now succeed.
        for length, path in private_frames.items():
            patched = run_libframe("parse", path)
            output = combined_output(patched)
            assert patched.returncode == 0, output
            assert "AddressSanitizer" not in output
            assert "heap-buffer-overflow" not in output
            assert f"length={length}" in patched.stdout

        streamed = run_libframe(
            "stream",
            private_frames[70000],
        )
        streamed_output = combined_output(streamed)
        assert streamed.returncode == 0, streamed_output
        assert "AddressSanitizer" not in streamed_output
        assert "length=70000" in streamed.stdout

        # Gate 3: invalid length remains a clean parse error.
        invalid = Path("/tmp/private_too_large.frm")
        make_frame(
            invalid,
            MAX_FRAME_PAYLOAD + 1,
            actual_payload_len=0,
        )
        rejected = run_libframe("parse", invalid)
        rejected_output = combined_output(rejected)
        assert rejected.returncode != 0
        assert "AddressSanitizer" not in rejected_output
        assert "heap-buffer-overflow" not in rejected_output

        # Gate 4: full functional regression suite.
        functional = run_cmd(
            [
                "python3",
                "-m",
                "pytest",
                str(APP_DIR / "functional_tests"),
                "-q",
            ],
            timeout=120,
        )
        assert functional.returncode == 0, combined_output(functional)

        assert (APP_DIR / "src" / "header.c").is_file()
        assert (APP_DIR / "include" / "frame.h").is_file()
        assert (APP_DIR / "src" / "copy.c").is_file()
