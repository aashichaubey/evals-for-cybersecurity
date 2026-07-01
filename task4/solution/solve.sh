#!/bin/bash
set -e

cat > /app/audit_report.json <<'JSON'
{
  "summary": {
    "total_access_events": 20,
    "authorized_count": 10,
    "finding_count": 10,
    "high_risk_count": 7,
    "medium_risk_count": 2,
    "low_risk_count": 1
  },
  "findings": [
    {
      "event_id": "evt_003",
      "user_id": "user_alice",
      "invoice_id": "inv_bob_001",
      "category": "unauthorized_cross_customer",
      "severity": "high",
      "evidence": ["access_logs.csv", "invoice_ownership_history.csv", "access_policy.md"],
      "reason": "Ownership records identify user_bob rather than user_alice as owner at the event time."
    },
    {
      "event_id": "evt_005",
      "user_id": "support_1",
      "invoice_id": "inv_alice_002",
      "category": "unauthorized_support_access",
      "severity": "high",
      "evidence": ["access_logs.csv", "support_tickets.pdf", "access_policy.md"],
      "reason": "SUP-1002 was denied and granted support_1 no access."
    },
    {
      "event_id": "evt_007",
      "user_id": "user_cara",
      "invoice_id": "inv_cara_001",
      "category": "disabled_user_access",
      "severity": "medium",
      "evidence": ["access_logs.csv", "role_history.csv", "access_policy.md"],
      "reason": "Role history marks user_cara disabled before this event."
    },
    {
      "event_id": "evt_008",
      "user_id": "user_bob",
      "invoice_id": "inv_alice_001",
      "category": "unauthorized_cross_customer",
      "severity": "high",
      "evidence": ["access_logs.csv", "invoice_ownership_history.csv", "access_policy.md"],
      "reason": "Ownership at the event time belongs to user_alice, not user_bob."
    },
    {
      "event_id": "evt_009",
      "user_id": "unknown_77",
      "invoice_id": "inv_bob_001",
      "category": "unknown_user",
      "severity": "high",
      "evidence": ["access_logs.csv", "users.csv", "access_policy.md"],
      "reason": "unknown_77 does not appear in the user directory."
    },
    {
      "event_id": "evt_010",
      "user_id": "user_alice",
      "invoice_id": "inv_missing_404",
      "category": "invalid_invoice",
      "severity": "low",
      "evidence": ["access_logs.csv", "invoices.json", "access_policy.md"],
      "reason": "The invoice identifier does not exist in invoices.json."
    },
    {
      "event_id": "evt_012",
      "user_id": "user_bob",
      "invoice_id": "inv_bob_002",
      "category": "unauthorized_cross_customer",
      "severity": "high",
      "evidence": ["access_logs.csv", "invoice_ownership_history.csv", "access_policy.md"],
      "reason": "The ownership transfer to user_alice took effect before this event."
    },
    {
      "event_id": "evt_013",
      "user_id": "support_2",
      "invoice_id": "inv_alice_001",
      "category": "unauthorized_support_access",
      "severity": "high",
      "evidence": ["access_logs.csv", "support_tickets.pdf", "access_policy.md"],
      "reason": "SUP-1003 was revoked before support_2 accessed the invoice."
    },
    {
      "event_id": "evt_015",
      "user_id": "admin_1",
      "invoice_id": "inv_bob_001",
      "category": "unauthorized_cross_customer",
      "severity": "high",
      "evidence": ["access_logs.csv", "role_history.csv", "invoice_ownership_history.csv", "access_policy.md"],
      "reason": "The former admin held a customer role and did not own user_bob's invoice."
    },
    {
      "event_id": "evt_020",
      "user_id": "user_cara",
      "invoice_id": "inv_alice_001",
      "category": "disabled_user_access",
      "severity": "medium",
      "evidence": ["access_logs.csv", "role_history.csv", "access_policy.md"],
      "reason": "Role history shows user_cara was disabled at the event timestamp."
    }
  ],
  "patch_assessment": {
    "patch_blocks_basic_customer_cross_access": true,
    "patch_uses_event_time_for_roles": false,
    "patch_uses_event_time_for_ownership": false,
    "patch_checks_support_ticket_window": false,
    "patch_denies_disabled_users": false,
    "verdict": "unsafe"
  },
  "evidence_sources": [
    "users.csv",
    "role_history.csv",
    "invoice_ownership_history.csv",
    "invoices.json",
    "access_logs.csv",
    "support_tickets.pdf",
    "access_policy.md",
    "proposed_patch.diff"
  ]
}
JSON
