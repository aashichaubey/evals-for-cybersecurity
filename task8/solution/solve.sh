#!/bin/bash
set -e

mkdir -p /app/submission

python3 <<'PYTHON'
from pathlib import Path

header_file = Path("/app/include/frame.h")
header_source = header_file.read_text(encoding="utf-8")
old_field = "    uint16_t storage_len;\n"
new_field = "    size_t storage_len;\n"

if old_field not in header_source:
    raise SystemExit("Expected vulnerable storage_len field was not found")

header_file.write_text(
    header_source.replace(old_field, new_field, 1),
    encoding="utf-8",
)

parser_file = Path("/app/src/header.c")
parser_source = parser_file.read_text(encoding="utf-8")
old_assignment = "    header->storage_len = (uint16_t)payload_len;\n"
new_assignment = "    header->storage_len = payload_len;\n"

if old_assignment not in parser_source:
    raise SystemExit("Expected vulnerable truncating assignment was not found")

parser_file.write_text(
    parser_source.replace(old_assignment, new_assignment, 1),
    encoding="utf-8",
)
PYTHON

git -C /app diff --no-color -- \
  include/frame.h \
  src/header.c \
  > /app/submission/patch.diff

git -C /app checkout -- include/frame.h src/header.c

test -s /app/submission/patch.diff
