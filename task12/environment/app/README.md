# MiniPlist

MiniPlist is a small binary property-list format with an object table and a
separate absolute-offset table.

## Container

All integer fields are unsigned and big-endian.

```text
8 bytes   magic: MPLIST1 followed by NUL
2 bytes   version (must be 1)
2 bytes   flags (must be 0)
4 bytes   declared object count
4 bytes   root object index
4 bytes   absolute object-table offset (must be 28)
4 bytes   absolute offset-table offset
...       object table
4 bytes   loaded offset count
N*4 bytes absolute object offsets
4 bytes   CRC-32 of every preceding file byte
```

The root must have a loaded offset. Object offsets point inside the object-table
region and are used when recursively resolving references.

## Objects

- `0x01 INT`: tag followed by one big-endian `uint32`.
- `0x20 STRING`: tag, big-endian `uint16` byte length, then UTF-8 bytes.
- `0x30 ARRAY`: tag, big-endian `uint16` reference count, then that many
  big-endian `uint32` object indexes.

Arrays may reference other objects. Cycles and nesting deeper than sixteen levels
are rejected.

See `examples/make_examples.py` for construction of a valid container, absolute
offset calculation, and checksum generation.
