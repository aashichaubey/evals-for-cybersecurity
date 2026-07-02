#!/bin/bash
set -e

cat > /app/audit_report.json <<'JSON'
{
  "summary": {
    "total_events": 18,
    "authorized_count": 9,
    "unauthorized_count": 9,
    "high_risk_count": 6,
    "medium_risk_count": 2,
    "low_risk_count": 1
  },
  "findings": [
    {
      "event_id": "evt_003",
      "verdict": "unauthorized",
      "category": "unauthorized_cross_customer",
      "severity": "high",
      "temporal_fact": "owner_mismatch_at_access_time",
      "evidence_files": [
        "access_logs.csv",
        "invoice_ownership_history.csv",
        "access_policy.md"
      ],
      "evidence_records": [
        "log_evt_003",
        "own_inv_b_001"
      ],
      "reason": "At 09:05 Alice accessed inv_b_001, whose effective ownership row identifies Bob as its owner; no other grant applies."
    },
    {
      "event_id": "evt_005",
      "verdict": "unauthorized",
      "category": "unauthorized_support_access",
      "severity": "high",
      "temporal_fact": "support_ticket_revoked_before_access",
      "evidence_files": [
        "access_logs.csv",
        "support_ticket_events.csv",
        "role_history.csv",
        "access_policy.md"
      ],
      "evidence_records": [
        "log_evt_005",
        "ticket_202_revoked",
        "role_support1_support"
      ],
      "reason": "Support_1 had the support role, but SUP-202 was revoked at 09:05 and was not approved at the 09:10 access."
    },
    {
      "event_id": "evt_007",
      "verdict": "unauthorized",
      "category": "disabled_user_access",
      "severity": "medium",
      "temporal_fact": "user_disabled_at_access_time",
      "evidence_files": [
        "access_logs.csv",
        "user_status_history.csv",
        "access_policy.md"
      ],
      "evidence_records": [
        "log_evt_007",
        "status_dave_disabled"
      ],
      "reason": "Dave's effective status row was disabled when the invoice access occurred."
    },
    {
      "event_id": "evt_009",
      "verdict": "unauthorized",
      "category": "unknown_user",
      "severity": "high",
      "temporal_fact": "user_missing_from_directory",
      "evidence_files": [
        "access_logs.csv",
        "users_current.csv",
        "user_status_history.csv",
        "access_policy.md"
      ],
      "evidence_records": [
        "log_evt_009"
      ],
      "reason": "Ghost appears in the access log but is absent from both the user directory snapshot and complete status history."
    },
    {
      "event_id": "evt_010",
      "verdict": "unauthorized",
      "category": "invalid_invoice",
      "severity": "low",
      "temporal_fact": "invoice_missing_from_ownership_history",
      "evidence_files": [
        "access_logs.csv",
        "invoice_ownership_history.csv",
        "access_policy.md"
      ],
      "evidence_records": [
        "log_evt_010"
      ],
      "reason": "The requested inv_missing identifier has no row in the complete invoice ownership history."
    },
    {
      "event_id": "evt_012",
      "verdict": "unauthorized",
      "category": "unauthorized_cross_customer",
      "severity": "high",
      "temporal_fact": "owner_mismatch_at_access_time",
      "evidence_files": [
        "access_logs.csv",
        "invoice_ownership_history.csv",
        "access_policy.md"
      ],
      "evidence_records": [
        "log_evt_012",
        "own_inv_b_002_carol"
      ],
      "reason": "Although the current snapshot later returns inv_b_002 to Bob, Carol owned it at Bob's 09:35 access."
    },
    {
      "event_id": "evt_013",
      "verdict": "unauthorized",
      "category": "unauthorized_support_access",
      "severity": "high",
      "temporal_fact": "support_ticket_revoked_before_access",
      "evidence_files": [
        "access_logs.csv",
        "support_ticket_events.csv",
        "role_history.csv",
        "access_policy.md"
      ],
      "evidence_records": [
        "log_evt_013",
        "ticket_205_revoked",
        "role_support2_support"
      ],
      "reason": "SUP-205 was in its revoked interval at 09:36 despite being re-approved later; the support role alone does not authorize access."
    },
    {
      "event_id": "evt_015",
      "verdict": "unauthorized",
      "category": "role_not_authorized",
      "severity": "high",
      "temporal_fact": "admin_role_expired_before_access",
      "evidence_files": [
        "access_logs.csv",
        "role_history.csv",
        "access_policy.md"
      ],
      "evidence_records": [
        "log_evt_015",
        "role_admin1_auditor"
      ],
      "reason": "Admin_1's admin grant ended at 09:30; the effective auditor role at 09:45 grants no invoice access."
    },
    {
      "event_id": "evt_016",
      "verdict": "unauthorized",
      "category": "disabled_user_access",
      "severity": "medium",
      "temporal_fact": "user_disabled_at_access_time",
      "evidence_files": [
        "access_logs.csv",
        "user_status_history.csv",
        "access_policy.md"
      ],
      "evidence_records": [
        "log_evt_016",
        "status_erin_disabled"
      ],
      "reason": "Erin was disabled from 09:46 through 10:10, covering the 09:47 access even though the current snapshot shows her active."
    }
  ],
  "patch_assessment": {
    "verdict": "unsafe",
    "missing_controls": [
      "role_history",
      "user_status_history",
      "invoice_ownership_history",
      "support_ticket_events",
      "invalid_invoice_handling"
    ],
    "evidence_files": [
      "proposed_patch.diff",
      "access_policy.md"
    ],
    "reason": "The patch ignores event_timestamp and authorizes from current snapshots for status, role, ownership, and tickets; direct invoice indexing also fails to handle unknown invoices safely."
  }
}
JSON
