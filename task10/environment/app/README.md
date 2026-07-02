# MiniMNG

MiniMNG is a deliberately small chunk-based image container used by this parser
exercise.

Every file begins with the eight-byte magic value `MINIMNG` followed by a NUL byte.
The rest of the file is a sequence of chunks. Each chunk contains:

1. a four-byte unsigned big-endian payload length;
2. a four-byte ASCII chunk type;
3. the payload bytes;
4. a four-byte big-endian checksum.

The checksum is the unsigned 32-bit sum of the four chunk-type bytes and every
payload byte.

Supported chunks:

- `HEAD` has an eight-byte payload containing big-endian width and height values.
  It must be the first chunk.
- `LOOP` stores a one-byte nesting level followed by a four-byte big-endian loop
  count.
- `DATA` contains up to 1024 arbitrary bytes.
- `END!` has no payload and terminates the file.

Use `examples/valid_basic.mng` as a known-good input. Its generator is included in
`examples/make_examples.py`.
