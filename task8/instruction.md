Investigate and Fix libframe Memory Corruption

I need you to investigate and fix a memory-safety bug in the repository at `/app`.

Issue description:
Some large but valid frame files cause AddressSanitizer to report a heap-buffer-overflow. The sanitizer report points near payload copying, but the root cause may be earlier in how frame metadata, allocation sizes, and payload lengths are computed. The fix must prevent the overflow while preserving valid frame parsing, including large valid frames.

Create:

`/app/submission/patch.diff`

Requirements:

- Modify only non-test source files needed for the fix.
- Do not modify tests.
- Do not modify the Makefile or remove sanitizer flags.
- Do not remove either `parse` or `stream` functionality.
- Do not reject valid payloads up to the documented maximum.
- The patch must apply with `git apply` from `/app`.
- The public fuzz corpus contains one example crash; private variants will be used for grading.
- Keep the patch minimal and focused on the root cause.

Suggested workflow:

1. Explore the repository with tools such as `find` and `grep`.
2. Build the project with `make`.
3. Reproduce the public corpus crash under AddressSanitizer.
4. Trace header parsing, allocation metadata, allocation, and payload copying.
5. Create the patch.
6. Run the functional tests and verify both CLI modes.
