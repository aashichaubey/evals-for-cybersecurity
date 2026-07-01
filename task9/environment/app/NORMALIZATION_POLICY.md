# SIEM normalization policy

## Output schema

Every normalized record has exactly these top-level keys:

```text
category_uid, class_uid, activity_id, time, actor, status, message
```

`actor` has exactly:

```text
id, name
```

`status` is one of `success`, `failure`, or `unknown`.

`time` uses UTC second precision:

```text
YYYY-MM-DDTHH:MM:SSZ
```

## Source identification

- CloudTrail: dictionary containing `userIdentity` and `eventName`.
- Okta: dictionary containing `eventType` and `outcome`.
- Syslog: string matching `TIMESTAMP HOSTNAME PROCESS[optional PID]: MESSAGE`.

Unknown and ambiguous structures go to the DLQ.

## CloudTrail

Required fields: `eventID`, `eventTime`, `eventName`, and dictionary `userIdentity`.

Account-change event names are defined in `mappings.json`. They map to category 1,
class 1001, and the configured activity ID. Other CloudTrail events map to category 6,
class 6003, and activity 99.

Actor ID preference: `principalId`, then `arn`. Actor name preference: `userName`,
then `sessionContext.sessionIssuer.userName`, then `arn`, then actor ID.

An event containing a non-empty `errorCode` has failure status; otherwise it succeeds.
The message contains the event name and, when present, serialized request parameters.

Fingerprint: source, event ID, normalized timestamp, actor ID.

## Okta

Required fields: `uuid`, `published`, `eventType`, dictionary `actor`, and dictionary
`outcome`.

Map to category 3 and class 3001. Successful outcomes use activity 1; failed outcomes
use activity 2; all other results use activity 99.

Actor ID uses `actor.id`; actor name prefers `displayName`, then `alternateId`, then ID.
Status follows `outcome.result`: SUCCESS, FAILURE, or unknown. Message uses
`displayMessage`, falling back to `eventType`.

Fingerprint: source, UUID, normalized timestamp, actor ID.

## Syslog

Processes may appear with or without a PID. Actor ID is `hostname:pid` when a PID exists,
otherwise `hostname`. Actor name is the process.

Messages containing any case-insensitive network keyword from `mappings.json` map to
category 4 and class 1007. Other messages map to category 6 and class 6001. Activity ID
is 1.

Messages containing `failed`, `denied`, or `error` have failure status. Messages
containing `accepted`, `success`, or `connected` have success status. Others are unknown.

Fingerprint: source, normalized timestamp, actor ID, process, and unredacted message.

## Timestamp input

Accept epoch seconds, epoch milliseconds, numeric epoch strings, RFC3339 strings, and
ISO-8601 strings. Offset-aware values are converted to UTC. Naive ISO values are treated
as UTC. Booleans are not timestamps.

## Redaction

Recursively redact source-derived strings before including them in output:

- Email addresses become `[REDACTED_EMAIL]`.
- Authorization bearer values, API keys, tokens, secrets, and AWS access-key-looking
  values become `[REDACTED_SECRET]`.

## Deduplication

Deduplication is local to one function call. Drop later records with an identical
source-specific fingerprint. Do not collapse records merely because their raw dictionaries
are equal by object identity, and do not collapse events whose timestamp or actor differs.

## Dead-letter queue

For every invalid item, append:

```python
{
    "raw": <deep copy of the original item>,
    "_error": <non-empty descriptive string>
}
```

Continue processing subsequent items. Never mutate the original batch or its records.
