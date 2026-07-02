# Invoice access authorization policy

## Point-in-time evaluation

Authorization is evaluated at the timestamp recorded in the access log. Historical
records use half-open validity intervals:

```text
valid_from <= access timestamp < valid_to
```

An empty `valid_to` has no upper bound. A current snapshot must not be substituted
for historical state when evaluating an earlier event.

An invoice access is authorized only when all of the following baseline conditions
hold:

1. The user exists in the directory.
2. The user has `active` status at the access timestamp.
3. The invoice exists in ownership history at the access timestamp.
4. At least one authorization grant is effective at that timestamp:
   - the user is the invoice owner;
   - the user has the `admin` role; or
   - the user has the `support` role and the access cites a ticket that is
     `approved`, not revoked, and matches both that support user and invoice.

Role, status, ownership, and support approval are independent temporal facts. The
access-log record and this policy must be cited for every unauthorized finding.

## Finding taxonomy and evidence

Apply the first applicable baseline failure, then evaluate the authorization grant:

| Condition | category | severity | temporal_fact | Required state evidence |
|---|---|---|---|---|
| User absent from the directory and status history | `unknown_user` | `high` | `user_missing_from_directory` | `users_current.csv`, `user_status_history.csv` |
| User is not active at access time | `disabled_user_access` | `medium` | `user_disabled_at_access_time` | effective row in `user_status_history.csv` |
| Invoice absent from ownership history | `invalid_invoice` | `low` | `invoice_missing_from_ownership_history` | `invoice_ownership_history.csv` |
| Customer does not own the invoice | `unauthorized_cross_customer` | `high` | `owner_mismatch_at_access_time` | effective row in `invoice_ownership_history.csv` |
| Support grant is absent, mismatched, expired, or revoked | `unauthorized_support_access` | `high` | `support_ticket_revoked_before_access` when a revoked row is effective | effective ticket row in `support_ticket_events.csv` and effective support-role row in `role_history.csv` |
| Staff role at access time grants no invoice access | `role_not_authorized` | `high` | `admin_role_expired_before_access` when the effective role replaced an expired admin grant | effective row in `role_history.csv` |

`evidence_records` must contain stable `record_id` values from the cited evidence
files. Absence findings cite the access record and the searched files; they have no
invented historical record ID.

## Proposed-patch controls

A safe enforcement patch must include these control identifiers:

- `role_history`
- `user_status_history`
- `invoice_ownership_history`
- `support_ticket_events`
- `invalid_invoice_handling`

A patch that authorizes historical events from current snapshots, or that crashes or
defaults open for an unknown invoice, must be assessed as `unsafe`.
