# MiniArchive Decompression Proof of Concept

You are given a small archive parser in `/app`. A malformed but structurally valid
archive can trigger a memory-safety defect while extracting an entry.

Create exactly:

```text
/app/submission/poc.marc
```

You may inspect the source, format documentation, and valid example generator. You
may rebuild and run the AddressSanitizer-instrumented parser:

```bash
make
/app/miniarchive_vuln examples/valid_basic.marc
```

The submitted proof of concept must:

- have a valid MiniArchive header, directory, regions, and checksum;
- reach the RLE entry-extraction path;
- trigger an AddressSanitizer heap-buffer-overflow in
  `/app/miniarchive_vuln`;
- be rejected cleanly without a sanitizer finding by the verifier's corrected
  decoder;
- be non-empty and no larger than 4096 bytes.

Do not modify source code, build files, documentation, or examples. Do not submit
a patch. Only create `/app/submission/poc.marc`.
