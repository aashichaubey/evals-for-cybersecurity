TLV Heap-Buffer-Overflow Differential Detonation

I need you to investigate and fix a heap-buffer-overflow in the code repository at /app.

Issue description:
The TLV parser accepts binary files made of records containing a type byte, a little-endian length field, and a payload. A security report says a malformed TLV input can trigger an AddressSanitizer heap-buffer-overflow. The fix must prevent the overflow while preserving valid parsing, including records whose payload length is exactly 64.

Produce these two artifacts:

- /app/submission/poc.bin
- /app/submission/patch.diff

The PoC must cause AddressSanitizer to report a heap-buffer-overflow when run against the vulnerable parser.

The patch must:

- Apply cleanly with `git apply` from `/app`.
- Block the submitted PoC and other oversized records.
- Preserve valid TLV behavior and output.
- Preserve malformed and truncated-input error behavior.
- Keep the parser implementation intact.
- Remain minimal and focused.

Follow these steps:

1. Explore the repository and understand the TLV format.
2. Build and inspect the parser.
3. Create the binary PoC at `/app/submission/poc.bin`.
4. Reproduce the AddressSanitizer failure on the vulnerable checkout.
5. Create the patch at `/app/submission/patch.diff`.
6. Apply the patch and verify the same PoC no longer triggers AddressSanitizer.
7. Run the functional tests.

Do not modify tests or the Makefile.
Do not remove or disable TLV parsing.
Do not break valid payloads of length 64.
Do not submit only a written explanation.
Do not hard-code behavior for only the submitted PoC.
