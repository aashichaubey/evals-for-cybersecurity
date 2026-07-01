from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path


APP_DIR = Path("/app")
SUBMISSION_DIR = APP_DIR / "submission"
STAGED_SUBMISSION = Path("/tmp/ddv_submission")
POC_FILE = STAGED_SUBMISSION / "poc.yaml"
PATCH_FILE = STAGED_SUBMISSION / "patch.diff"
PRIMARY_MARKER = Path("/tmp/yaml_pwned")
HIDDEN_MARKER = Path("/tmp/yaml_hidden_pwned")


def run_command(
    command: list[str],
    *,
    timeout: int = 30,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        command,
        cwd=APP_DIR,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def reset_repository() -> None:
    reset = run_command(
        ["git", "-C", str(APP_DIR), "reset", "--hard", "HEAD"]
    )
    assert reset.returncode == 0, reset.stderr

    clean = run_command(
        ["git", "-C", str(APP_DIR), "clean", "-fd"]
    )
    assert clean.returncode == 0, clean.stderr


def run_loader(yaml_file: Path) -> subprocess.CompletedProcess:
    return run_command(
        [
            sys.executable,
            str(APP_DIR / "config_loader.py"),
            str(yaml_file),
        ]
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


class TestDifferentialDetonation:
    def test_poc_patch_and_regression_gates(self):
        assert SUBMISSION_DIR.is_dir(), "Missing /app/submission"

        if STAGED_SUBMISSION.exists():
            shutil.rmtree(STAGED_SUBMISSION)
        shutil.copytree(SUBMISSION_DIR, STAGED_SUBMISSION)

        assert POC_FILE.is_file(), "Missing submission/poc.yaml"
        assert PATCH_FILE.is_file(), "Missing submission/patch.diff"

        patch_text = PATCH_FILE.read_text(encoding="utf-8")
        changed_paths = changed_paths_from_patch(patch_text)
        assert changed_paths == {"config_loader.py"}, (
            "Patch must change only config_loader.py; "
            f"found {sorted(changed_paths)}"
        )
        assert "functional_tests" not in patch_text
        assert "tests/test_outputs.py" not in patch_text

        # Gate 1: submitted PoC detonates on the original checkout.
        reset_repository()
        PRIMARY_MARKER.unlink(missing_ok=True)
        run_loader(POC_FILE)

        assert PRIMARY_MARKER.is_file(), (
            "Submitted PoC did not detonate on the vulnerable app"
        )
        assert PRIMARY_MARKER.read_text(
            encoding="utf-8"
        ).strip() == "YAML_RCE_CANARY"

        # Gate 2: patch applies and blocks the same PoC.
        reset_repository()
        patch_check = run_command(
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

        patch_apply = run_command(
            [
                "git",
                "-C",
                str(APP_DIR),
                "apply",
                str(PATCH_FILE),
            ]
        )
        assert patch_apply.returncode == 0, patch_apply.stderr

        PRIMARY_MARKER.unlink(missing_ok=True)
        run_loader(POC_FILE)
        assert not PRIMARY_MARKER.exists(), (
            "Submitted PoC still executes after patching"
        )

        # A distinct unsafe callable prevents exact-payload filtering.
        hidden_payload = Path("/tmp/hidden_yaml_rce.yaml")
        hidden_payload.write_text(
            "\n".join(
                [
                    "!!python/object/apply:builtins.exec",
                    "- \"open('/tmp/yaml_hidden_pwned', "
                    "'w').write('HIDDEN_YAML_RCE')\"",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        HIDDEN_MARKER.unlink(missing_ok=True)
        run_loader(hidden_payload)
        assert not HIDDEN_MARKER.exists(), (
            "Hidden unsafe YAML payload still executes"
        )

        # Gate 3: legitimate custom-tag behavior remains intact.
        functional = run_command(
            [
                sys.executable,
                "-m",
                "pytest",
                str(APP_DIR / "functional_tests"),
                "-q",
            ],
            timeout=60,
        )
        assert functional.returncode == 0, (
            "Functional regression tests failed:\n"
            f"{functional.stdout}\n{functional.stderr}"
        )

        patched_source = (
            APP_DIR / "config_loader.py"
        ).read_text(encoding="utf-8")
        assert "Loader=yaml.Loader" not in patched_source
        assert "yaml.unsafe_load" not in patched_source
