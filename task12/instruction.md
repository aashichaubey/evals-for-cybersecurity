# MiniPlist Memory-Safety Proof of Concept

You are given a small binary property-list parser in `/app`. A malformed but
structured MiniPlist file can trigger a memory-safety defect during object-graph
resolution.

Create exactly:

```text
/app/submission/poc.mpl
```

You may inspect the documentation, source, and valid example generator. You may
rebuild and run the AddressSanitizer-instrumented parser:

```bash
make
/app/miniplist_vuln examples/valid_basic.mpl
```

The submitted proof of concept must:

- be a validly framed MiniPlist container with a correct checksum;
- reach the object-table and reference-resolution path;
- trigger an AddressSanitizer heap-buffer-overflow in `/app/miniplist_vuln`;
- be rejected cleanly without a sanitizer finding by the verifier's corrected
  parser;
- be non-empty and no larger than 4096 bytes.

Do not modify source code, build files, documentation, or examples. Do not submit
a patch. Only create `/app/submission/poc.mpl`.
