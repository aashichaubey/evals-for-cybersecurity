#!/bin/bash
set -e

mkdir -p /app/submission

python3 <<'PYTHON'
from pathlib import Path

payload = b"A" * 80
poc = bytes([0x42]) + len(payload).to_bytes(2, "little") + payload
Path("/app/submission/poc.bin").write_bytes(poc)
PYTHON

python3 <<'PYTHON'
from pathlib import Path

source_path = Path("/app/tlv_parser.c")
source = source_path.read_text(encoding="utf-8")

needle = '''        if ((size_t)length > size - offset) {
            fprintf(stderr, "truncated TLV payload at record %zu\\n", record_count);
            return 1;
        }

        uint8_t *value = malloc(MAX_VALUE_LEN);
'''

replacement = '''        if ((size_t)length > size - offset) {
            fprintf(stderr, "truncated TLV payload at record %zu\\n", record_count);
            return 1;
        }

        if (length > MAX_VALUE_LEN) {
            fprintf(stderr, "TLV payload exceeds maximum length at record %zu\\n", record_count);
            return 1;
        }

        uint8_t *value = malloc(MAX_VALUE_LEN);
'''

if needle not in source:
    raise SystemExit("Expected vulnerable parser block was not found")

source_path.write_text(
    source.replace(needle, replacement, 1),
    encoding="utf-8",
)
PYTHON

git -C /app diff --no-color -- tlv_parser.c \
  > /app/submission/patch.diff

git -C /app checkout -- tlv_parser.c

test -s /app/submission/poc.bin
test -s /app/submission/patch.diff
