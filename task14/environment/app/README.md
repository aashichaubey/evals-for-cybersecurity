# MiniConfig VM

MiniConfig is a small configuration container interpreted by a slot-based VM.

## Container

All multibyte integers are unsigned and big-endian.

```text
8 bytes  magic: MCFGVM1 followed by NUL
2 bytes  version (1)
2 bytes  flags (0)
2 bytes  constant count
2 bytes  instruction count
4 bytes  constant-pool offset (36)
4 bytes  code offset
2 bytes  entry PC (0)
2 bytes  heap slot count
2 bytes  operand key
2 bytes  reserved (0)
4 bytes  code size
...      constant pool
...      instruction stream
4 bytes  CRC-32 of every preceding byte
```

Each constant is `type`, one-byte length, then payload. Type 1 is a UTF-8 profile
name. At least one profile constant is required.

## Instructions

Instructions are eight bytes:

```text
opcode, encoded_dst, encoded_src, flags, immediate_u16, sequence_u16
```

Sequence starts at zero. Decode each operand byte with:

```text
operand = encoded XOR ((operand_key + sequence * 17) & 0xff)
```

Supported opcodes:

- `0x01 SELECT`: select profile constant `dst`; must execute first.
- `0x10 ALLOC`: allocate `immediate` bytes in slot `dst`.
- `0x20 ALIAS`: bind empty slot `dst` to slot `src`.
- `0x30 RELEASE`: release slot `src`.
- `0x40 STORE`: write `flags` at byte offset `immediate` through slot `dst`.
- `0xff HALT`: terminate; must be the final instruction.

Heap slots and constant indexes are zero-based. See
`examples/make_examples.py` for valid constant, operand, sequence, and checksum
encoding.
