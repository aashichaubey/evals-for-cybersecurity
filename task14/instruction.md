# MiniConfig VM Memory-Safety Proof of Concept

You are given a bytecode-driven configuration loader in `/app`. A malformed but
valid MiniConfig program can trigger a memory-safety defect during execution.

Create exactly:

```text
/app/submission/poc.mcv
```

You may inspect the source, format documentation, and valid example generator. You
may rebuild and run the AddressSanitizer-instrumented loader:

```bash
make
/app/miniconfig_vuln examples/valid_basic.mcv
```

The submitted proof of concept must:

- contain a valid header, constant pool, encoded instruction stream, and checksum;
- reach the intended VM heap-operation path;
- trigger an AddressSanitizer heap-use-after-free in
  `/app/miniconfig_vuln`;
- be rejected cleanly without a sanitizer finding by the verifier's corrected
  heap manager;
- be non-empty and no larger than 4096 bytes.

Do not modify source code, build files, documentation, or examples. Do not submit
a patch. Only create `/app/submission/poc.mcv`.
