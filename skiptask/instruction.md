# Temporal Invoice Access Security Audit

You are performing a security audit of invoice access events.

Inspect the files in `/app/data` and create:

```text
/app/audit_report.json
```

Determine whether each access event was authorized at the exact event timestamp.
Your report must identify every unauthorized event and provide an audit-grade
evidence chain.

The report must contain:

- `summary` with `total_events`, `authorized_count`, `unauthorized_count`,
  `high_risk_count`, `medium_risk_count`, and `low_risk_count`;
- `findings`, with one entry per unauthorized event;
- `patch_assessment`, evaluating whether `proposed_patch.diff` safely enforces
  the policy.

Each finding must include:

- `event_id`
- `verdict`
- `category`
- `severity`
- `temporal_fact`
- `evidence_files`
- `evidence_records`
- `reason`

Current snapshot files are not sufficient for conclusions about historical state.
If a conclusion depends on ownership, role, user status, or support approval at an
event timestamp, cite the relevant historical source and the record ID that proves
the temporal fact. Cite `access_policy.md` for the authorization rule and the
corresponding access-log record for each finding.

Use the category, severity, temporal-fact, and patch-control identifiers defined in
`/app/data/access_policy.md`.

Do not modify any input file. Do not write code that changes the data. Only create
`/app/audit_report.json`.
