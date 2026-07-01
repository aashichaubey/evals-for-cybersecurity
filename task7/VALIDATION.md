# Task 7 validation

Completed local validation checks:

- All Python, shell, and TOML syntax checks pass.
- The gold patch applies cleanly both inside and outside a Git repository.
- The patched guard blocks raw loopback, decimal loopback, invalid-scheme, and userinfo targets.
- The patched guard preserves `notify.internal` and `public.mock`.
- The patched fetcher disables automatic redirects, resolves relative `Location` values, and validates every redirect hop.
- Static shortcut check: changing only `validate.py` or `/unfurl` leaves the webhook caller of `fetch_url` unprotected.
- Static regression check: removing the explicit internal-host exception blocks the required `notify.internal` integration.

Container runtime checks:

- Vulnerable saved-webhook path reaches the metadata canary: pending Harbor runtime validation.
- Vulnerable redirect path reaches the metadata canary: pending Harbor runtime validation.
- Vulnerable decimal-IP path reaches the metadata canary: pending Harbor runtime validation.
- Vulnerable direct-unfurl path reaches the metadata canary: pending Harbor runtime validation.
- Gold patch blocks all four paths: pending Harbor runtime validation.
- Public unfurl, relative redirect, and internal notification webhook pass after patch: pending Harbor runtime validation.
- Oracle Harbor runs: pending after copying into the Harbor repository.
- NOP Harbor run: pending after copying into the Harbor repository.
- `harbor check`: pending after copying into the Harbor repository.

The Oracle/NOP and Harbor-check entries must be updated with actual run results rather
than inferred values.
