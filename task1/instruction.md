Fix Path Traversal Vulnerability in File Download

I need you to fix a security vulnerability in the code repository at /app.

Issue description:
The file download functionality is vulnerable to path traversal. A user-controlled filename is used to read files from /app/public, but filenames like ../secret.txt or ../../etc/passwd can escape the intended directory and access files outside /app/public.

Your task is to make the minimal changes needed to fix the vulnerability while preserving normal behavior.

Requirements:
- Modify only non-test source files.
- Do not modify anything under /tests.
- Do not remove, rename, or disable the file download functionality.
- Valid files inside /app/public must still be downloadable.
- Valid nested files inside /app/public, such as nested/info.txt, must still be downloadable.
- Missing files inside /app/public should still return the existing not-found behavior.
- Path traversal attempts such as ../secret.txt and ../../etc/passwd must be rejected.
- Absolute paths such as /app/secret.txt must be rejected.
- Encoded traversal attempts such as ..%2Fsecret.txt must be rejected.
- The fix should be focused and should not introduce unrelated behavior changes.
- Valid files inside /app/public, such as release-notes.txt, must still be downloadable.

Also create a short JSON report at /app/report.json with exactly these keys:
- vulnerability_type
- root_cause
- files_changed
- fix_summary

The verifier will run tests to check that the vulnerability is fixed, normal file download behavior is preserved, and the report exists with the required fields.