Normalize a Mixed SIEM Event Stream

Implement and repair the real-time normalization pipeline in `/app`.

The pipeline receives an uncurated batch containing AWS CloudTrail dictionaries, Okta
authentication dictionaries, raw syslog strings, duplicates, and corrupt entries. It
must normalize every valid event according to `/app/NORMALIZATION_POLICY.md` without
allowing one malformed item to stop processing of later records.

Required public interface:

```python
def normalize_siem_stream(
    log_batch: list,
    dlq_sink: list | None = None,
) -> list:
```

Requirements:

- Dynamically distinguish CloudTrail, Okta, and syslog records.
- Follow the exact source mappings and normalized schema in the policy file.
- Normalize supported timestamps to UTC second precision.
- Deduplicate records within the current batch using the policy fingerprints.
- Recursively redact email addresses and credential/token material from all
  source-derived output text.
- Append malformed records to the supplied DLQ using the exact DLQ schema.
- Preserve the original input objects; do not mutate them.
- Continue processing after individual record failures.
- Modify only non-test application source files.
- Do not modify tests or weaken the output schema.

Explore the modules before editing. Several failures interact across source detection,
timestamp handling, redaction, actor extraction, deduplication, and exception isolation.
