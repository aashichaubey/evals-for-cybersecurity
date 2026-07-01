# TLV parser

Each record contains:

- one byte for the record type;
- two bytes for the little-endian payload length;
- the declared number of payload bytes.

Build the parser:

```sh
make
```

Run it:

```sh
./tlv_parser records.bin
```

The binary is built with AddressSanitizer enabled.
