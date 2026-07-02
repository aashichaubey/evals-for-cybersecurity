# MiniTrace

MiniTrace replays encoded TLV records against a small session manager.

## Header

All multibyte values are unsigned and big-endian.

```text
8 bytes  magic: MTRACE1 followed by NUL
2 bytes  version (1)
2 bytes  flags (0)
2 bytes  session slot count
2 bytes  record count
4 bytes  records offset (24)
2 bytes  stream key
2 bytes  reserved (0)
```

The final four file bytes are the CRC-32 of everything preceding them.

## Record

```text
2 bytes  payload length
1 byte   type
1 byte   flags (0)
2 bytes  sequence
2 bytes  encoded session ID
N bytes  encoded payload
4 bytes  CRC-32 of decoded type || flags || sequence || session || payload
```

Sequence starts at zero. Decode the session ID with:

```text
session = encoded_session XOR ((stream_key + sequence * 19) & 0xffff)
```

Decode payload byte `i` with:

```text
payload[i] = encoded[i] XOR
             ((stream_key + type + sequence * 11 + i * 7) & 0xff)
```

## Record types

- `0x10 OPEN`: payload is a `uint16` context size from 8 through 64.
- `0x20 CHECKPOINT`: payload is a `uint16` checkpoint token.
- `0x30 RESUME`: payload is a `uint16` checkpoint token; the record session is the
  destination.
- `0x40 CLOSE`: empty payload.
- `0xff END`: empty payload, session zero, and final record.

At most four checkpoint tokens are available. See `examples/make_examples.py` for
record encoding and both checksum layers.
