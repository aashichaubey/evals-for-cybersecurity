Temporal Invoice Access Audit
I need you to perform a security access audit using the evidence in /app/data.
The company suspects that invoice-viewing activity includes unauthorized access. Authorization depends on the user's role and account status at the event timestamp, invoice ownership at the event timestamp, and any active support approval at that timestamp.
Analyze every evidence file in /app/data, including:
users.csv
role_history.csv
invoice_ownership_history.csv
invoices.json
access_logs.csv
support_tickets.pdf
access_policy.md
proposed_patch.diff
Your tasks are:
Determine whether each invoice-view event was authorized under access_policy.md.
Use event timestamps when resolving role, status, ownership, and support approval state.
Treat duplicate or retry events as independent events. Do not deduplicate them.
Distinguish unknown invoice IDs from unauthorized access to real invoices.
Use the support-ticket PDF to distinguish approved, denied, expired, and revoked support access.
Assess whether proposed_patch.diff fully enforces the policy.
Write the completed audit to /app/audit_report.json.
The report must use exactly these top-level keys:
summary
findings
patch_assessment
evidence_sources
The summary object must contain exactly:
total_access_events
authorized_count
finding_count
high_risk_count
medium_risk_count
low_risk_count
Each finding must contain exactly:
event_id
user_id
invoice_id
category
severity
evidence
reason
The evidence field must be a non-empty list naming the files used to support that finding. Every reason must be a non-empty explanation containing concrete evidence, such as a ticket identifier, role state, ownership change, or account status.
The patch_assessment object must contain exactly:
patch_blocks_basic_customer_cross_access
patch_uses_event_time_for_roles
patch_uses_event_time_for_ownership
patch_checks_support_ticket_window
patch_denies_disabled_users
verdict
The evidence_sources list must identify all evidence files used in the audit.
Numeric counts must be JSON numbers. The five patch assessment fields whose
names begin with patch_ must be JSON booleans, not strings. The verdict
field must be the JSON string "safe" or "unsafe".
Follow the policy's interval-boundary rules and classification precedence exactly. Do not modify the evidence files.