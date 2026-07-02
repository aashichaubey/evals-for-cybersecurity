# MiniMNG 2

MiniMNG 2 is a compact chunk-based indexed-image format.

Files begin with the eight-byte magic `MINMNG2` followed by a NUL byte. Every chunk
then contains:

1. four-byte big-endian payload length;
2. four-byte ASCII type;
3. two-byte big-endian sequence number;
4. payload bytes;
5. four-byte CRC-32 over `type || sequence || payload`.

Sequence numbers begin at zero and increase by one.

The supported chunk order is `HEAD`, `PLTE`, `FRAM`, `END!`.

- `HEAD` contains big-endian `uint16` width, height, and declared palette slots,
  followed by a big-endian `uint32` frame count.
- `PLTE` begins with a big-endian `uint16` entry count, followed by three RGB bytes
  per entry.
- `FRAM` begins with a big-endian `uint16` decoded bytecode length. The remaining
  bytes are RLE pairs `(count, value)`. A count of zero is invalid.
- `END!` has no payload.

Decoded frame bytecode supports:

- `0x10`, followed by big-endian `uint16 x`, `uint16 y`, and `uint16 palette_index`,
  which paints one indexed pixel;
- `0xff`, which terminates the frame and must be its last decoded byte.

Limits are intentionally small: dimensions are at most 64, palette declarations are
at most 32, and decoded frames are at most 256 bytes.

Use `examples/valid_basic.mng` as a known-good file. Its generator demonstrates the
container framing, CRC calculation, and RLE representation.
