Fix Unauthorized Invoice Access

I need you to fix a security vulnerability in the code repository at /app.

Issue description:
A customer reported that they can access invoices belonging to other customers by changing the invoice_id passed to the invoice lookup function. The issue appears in the invoice retrieval flow. The fix should prevent unauthorized invoice access while preserving legitimate customer access and support staff lookup behavior.

Your task is to make the minimal changes to non-test source files in the repository so the unauthorized access described above is no longer possible.

Follow these steps:

1. EXPLORATION:
   - Explore the repository structure using tools such as find and grep.
   - Locate the invoice retrieval flow.
   - Identify where user identity, roles, and invoice ownership are represented.
   - Understand the surrounding behavior before editing.

2. ANALYSIS:
   - Analyze the root cause and consider possible fixes.
   - Preserve the existing error behavior for unauthenticated users.
   - Preserve the existing error behavior for missing invoices.
   - Preserve support staff lookup behavior where intended.
   - Avoid broad changes that disable invoice lookup.

3. IMPLEMENTATION:
   - Edit source code to implement a minimal focused fix.
   - Modify only non-test source files.
   - Do not modify anything under /tests.
   - Do not remove, rename, or disable get_invoice.
   - Do not hard-code hidden test cases.

4. VERIFICATION:
   - Run the available tests if useful.
   - Review your changes to ensure unauthorized access is fixed and normal behavior is preserved.

Also create a short JSON report at /app/report.json with exactly these keys:
- vulnerability_type
- root_cause
- files_changed
- fix_summary

The verifier will check that unauthorized invoice access is blocked, legitimate behavior is preserved, and the report exists with the required fields.