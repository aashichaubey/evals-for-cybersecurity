from __future__ import annotations

import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 5:
        print(
            "usage: make_frame.py OUTPUT LABEL PAYLOAD_SIZE FILL_BYTE",
            file=sys.stderr,
        )
        return 2

    output = Path(sys.argv[1])
    label = sys.argv[2].encode("utf-8")
    payload_size = int(sys.argv[3])
    fill = int(sys.argv[4], 0)

    if len(label) > 31:
        raise ValueError("label must be at most 31 bytes")
    if not 0 <= payload_size <= 0xFFFFFFFF:
        raise ValueError("payload size is outside uint32 range")
    if not 0 <= fill <= 255:
        raise ValueError("fill byte must be between 0 and 255")

    frame = (
        b"FRM1"
        + payload_size.to_bytes(4, "little")
        + bytes([len(label)])
        + label
        + bytes([fill]) * payload_size
    )
    output.write_bytes(frame)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
