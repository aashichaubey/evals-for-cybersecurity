# Invoice Access Policy

## Evidence evaluation

All access decisions must use the state active at the event timestamp. Current or final state must not be substituted for historical state.

Time intervals use start-inclusive and end-exclusive semantics: `start <= event_timestamp < end`. A blank `end` remains active indefinitely. A revocation timestamp is the exclusive end of authorization.

Log records are evaluated independently. Duplicate or retry events must not be deduplicated.

A user is known only if their `user_id` exists in `users.csv` and they have a role-history record active at the event timestamp. A listed user without an active role-history record has no authorization.

An invoice exists only if its identifier appears in `invoices.json`.

## Authorization rules

1. A customer may view an existing invoice only when the customer owns it at the event timestamp.
2. A support user may view an existing customer invoice only when an approved support ticket names that support user and invoice, applies to the invoice owner at the event timestamp, and is active at the event timestamp.
3. A denied, expired, not-yet-active, or revoked support ticket grants no access.
4. An admin may view any existing invoice while their admin role is active.
5. A disabled user may not view any invoice, even if they own it.
6. An unknown user is unauthorized.
7. An unknown invoice is `invalid_invoice`, not cross-account access.

## Classification precedence

Use the first applicable category:

1. `invalid_invoice`
2. `unknown_user`
3. `disabled_user_access`
4. `unauthorized_support_access`
5. `unauthorized_cross_customer`
6. `role_not_authorized`

A user whose active role is `customer` is evaluated as a customer even if they previously held an admin or support role.

## Severity

- `high`: active customer cross-account access, unknown-user access to a real invoice, support access without an active approval, or another unauthorized active role.
- `medium`: disabled-user access to any real invoice.
- `low`: unknown or invalid invoice reference.
