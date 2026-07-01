from pathlib import Path


OUTPUT = Path(__file__).parent / "seed_large.frm"
LABEL = b"public-seed"
PAYLOAD = b"S" * 68017

OUTPUT.write_bytes(
    b"FRM1"
    + len(PAYLOAD).to_bytes(4, "little")
    + bytes([len(LABEL)])
    + LABEL
    + PAYLOAD
)
