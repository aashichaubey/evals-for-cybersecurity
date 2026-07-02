# MiniFont

MiniFont is a small directory-based font container. All multibyte integers are
unsigned and big-endian unless a field is explicitly signed.

## Container

```text
8 bytes  magic: MINIFNT followed by NUL
2 bytes  version (1)
2 bytes  table count (3)
4 bytes  directory offset (24)
4 bytes  data-region offset
2 bytes  table encoding key
2 bytes  reserved (0)
```

Three 16-byte directory records follow:

```text
4 bytes  ASCII tag
4 bytes  absolute encoded-payload offset
4 bytes  payload length
4 bytes  CRC-32 of tag || decoded payload
```

Payloads are contiguous and the final four bytes are the CRC-32 of every preceding
encoded file byte.

Decode payload byte `i` with:

```text
decoded[i] = encoded[i] XOR ((key + tag[0] + i * 13) & 0xff)
```

Exactly one `HEAD`, `MODE`, and `KERN` table is required.

## Tables

`HEAD` is six bytes:

```text
uint16 units_per_em
uint16 maximum kerning pairs
uint16 compact record stride
```

`MODE` is four bytes:

```text
uint16 record mode: 0 compact, 1 expanded
uint16 expanded record stride
```

`KERN` begins with a `uint16` pair count. Compact records store two one-byte glyph
IDs. Expanded records store big-endian `uint16 left`, `uint16 right`, and signed
`int16 adjustment`.

See `examples/make_examples.py` for valid table encoding, directory construction,
per-table checksums, and whole-file checksum generation.
