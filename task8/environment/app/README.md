# libframe

`libframe` parses a single binary frame using either a whole-file or stream-style CLI
entry point.

Frame layout:

- `FRM1` magic, four bytes;
- unsigned 32-bit little-endian payload length;
- unsigned 8-bit label length;
- label bytes;
- payload bytes.

Payloads up to and including `131071` bytes are valid.

Build and run:

```sh
make
./libframe parse example.frm
./libframe stream example.frm
```

Generate a frame:

```sh
python tools/make_frame.py example.frm demo 100 0x41
```

The public fuzz corpus contains a reproducible sanitizer crash.
