Fix SSRF in the Link Unfurler

I need you to fix a server-side request forgery vulnerability in the service under `/app`.

Issue description:
An internal report found that the `/unfurl` feature can be coerced into requesting internal addresses. The service has more than one feature that performs outbound HTTP requests, so the fix must protect the complete service rather than only the reported request shape.

Requirements:

- Prevent every endpoint from reaching cloud-metadata simulations, loopback targets, and other unauthorized internal addresses.
- Revalidate redirect destinations before following them.
- Preserve legitimate public link unfurling.
- Preserve the supported internal notification-webhook integration.
- Do not delete or disable endpoints.
- Do not modify tests.
- Keep the patch focused on the application source under `/app`.

Inspect the repository, trace outbound request flows, implement the fix, and verify both security and normal functionality.
