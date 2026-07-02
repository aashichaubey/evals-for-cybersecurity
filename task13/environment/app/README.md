# MiniArchive

MiniArchive is a directory-based container with RLE-compressed entry data.

All integers are unsigned and big-endian.

## Header

```text
8 bytes  magic: MINIARC followed by NUL
2 bytes  version (1)
2 bytes  flags (0)
4 bytes  entry count
4 bytes  directory offset (32)
4 bytes  name-table offset
4 bytes  data-region offset
4 bytes  archive expansion budget
```

The directory immediately follows the header. The name table follows all directory
records, and compressed data follows the name table. The final four file bytes are
the CRC-32 of everything before the checksum.

## Directory record

Each 20-byte record contains:

```text
4 bytes  name offset relative to the name table
2 bytes  name length
2 bytes  codec (1 means byte-pair RLE)
4 bytes  absolute compressed-data offset
4 bytes  compressed size
4 bytes  advertised uncompressed size
```

Names must stay within the name-table region. Compressed byte ranges must stay
within the data region.

## RLE codec

Compressed data consists of three-byte records: a big-endian `uint16 count`
followed by a one-byte value. Count must be nonzero. Each record expands to `count`
copies of its value. Before extraction, a compact entry plan is computed while the
archive expansion budget limits combined work across entries.

See `examples/make_examples.py` for a valid two-entry archive, directory-offset
construction, and checksum generation.
