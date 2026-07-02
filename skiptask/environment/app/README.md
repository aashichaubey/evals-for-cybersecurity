# Invoice access audit dataset

This directory contains evidence for a point-in-time authorization audit.

`access_logs.csv` contains the events under review. Current snapshot files describe
the state at the end of the supplied timeline and are convenient operational views,
but they cannot establish what was true at an earlier access timestamp.

Historical files use half-open validity intervals:

```text
valid_from <= event timestamp < valid_to
```

An empty `valid_to` means the record remains effective. Use the stable `record_id`
columns when citing evidence. The policy defines authorization rules, finding
taxonomy, risk levels, and identifiers used to assess the proposed patch.
