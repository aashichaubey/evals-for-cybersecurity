from __future__ import annotations

import json
from pathlib import Path

import pytest


REPORT_FILE = Path("/app/audit_report.json")
DATA_DIR = Path("/app/data")
TOP_LEVEL_KEYS = {"summary", "findings", "patch_assessment", "evidence_sources"}
EXPECTED_SUMMARY = {
    "total_access_events": 20,
    "authorized_count": 10,
    "finding_count": 10,
    "high_risk_count": 7,
    "medium_risk_count": 2,
    "low_risk_count": 1,
}
EXPECTED_FINDINGS = {
    "evt_003": ("user_alice", "inv_bob_001", "unauthorized_cross_customer", "high"),
    "evt_005": ("support_1", "inv_alice_002", "unauthorized_support_access", "high"),
    "evt_007": ("user_cara", "inv_cara_001", "disabled_user_access", "medium"),
    "evt_008": ("user_bob", "inv_alice_001", "unauthorized_cross_customer", "high"),
    "evt_009": ("unknown_77", "inv_bob_001", "unknown_user", "high"),
    "evt_010": ("user_alice", "inv_missing_404", "invalid_invoice", "low"),
    "evt_012": ("user_bob", "inv_bob_002", "unauthorized_cross_customer", "high"),
    "evt_013": ("support_2", "inv_alice_001", "unauthorized_support_access", "high"),
    "evt_015": ("admin_1", "inv_bob_001", "unauthorized_cross_customer", "high"),
    "evt_020": ("user_cara", "inv_alice_001", "disabled_user_access", "medium"),
}
EXPECTED_PATCH = {
    "patch_blocks_basic_customer_cross_access": True,
    "patch_uses_event_time_for_roles": False,
    "patch_uses_event_time_for_ownership": False,
    "patch_checks_support_ticket_window": False,
    "patch_denies_disabled_users": False,
    "verdict": "unsafe",
}
EXPECTED_SOURCES = {
    "users.csv",
    "role_history.csv",
    "invoice_ownership_history.csv",
    "invoices.json",
    "access_logs.csv",
    "support_tickets.pdf",
    "access_policy.md",
    "proposed_patch.diff",
}
FINDING_KEYS = {
    "event_id", "user_id", "invoice_id", "category",
    "severity", "evidence", "reason",
}


def load_report() -> dict:
    assert REPORT_FILE.is_file(), f"Missing required report: {REPORT_FILE}"
    report = json.loads(REPORT_FILE.read_text(encoding="utf-8"))
    assert isinstance(report, dict)
    return report


class TestTemporalAccessAudit:
    def test_required_evidence_files_exist(self):
        for filename in EXPECTED_SOURCES:
            assert (DATA_DIR / filename).is_file(), f"Missing evidence: {filename}"

    def test_top_level_schema_and_summary(self):
        report = load_report()
        assert set(report) == TOP_LEVEL_KEYS
        summary = report["summary"]
        assert set(summary) == set(EXPECTED_SUMMARY)
        for key, expected in EXPECTED_SUMMARY.items():
            assert type(summary[key]) is int
            assert summary[key] == expected

    def test_finding_ids_and_contents(self):
        findings_list = load_report()["findings"]
        assert isinstance(findings_list, list)
        assert len(findings_list) == len(EXPECTED_FINDINGS)
        findings = {item["event_id"]: item for item in findings_list}
        assert len(findings) == len(findings_list)
        assert set(findings) == set(EXPECTED_FINDINGS)

        for event_id, expected in EXPECTED_FINDINGS.items():
            finding = findings[event_id]
            assert set(finding) == FINDING_KEYS
            assert (
                finding["user_id"],
                finding["invoice_id"],
                finding["category"],
                finding["severity"],
            ) == expected
            assert isinstance(finding["reason"], str) and finding["reason"].strip()
            assert isinstance(finding["evidence"], list) and finding["evidence"]
            evidence = set(finding["evidence"])
            assert "access_logs.csv" in evidence
            if finding["category"] == "unauthorized_cross_customer":
                assert "invoice_ownership_history.csv" in evidence
            if finding["category"] == "unauthorized_support_access":
                assert "support_tickets.pdf" in evidence
            if finding["category"] == "disabled_user_access":
                assert "role_history.csv" in evidence
            if finding["category"] == "unknown_user":
                assert "users.csv" in evidence
            if finding["category"] == "invalid_invoice":
                assert "invoices.json" in evidence

        assert "role_history.csv" in findings["evt_015"]["evidence"]

    @pytest.mark.parametrize(
        ("event_id", "accepted_terms"),
        [
            ("evt_005", ("sup-1002",)),
            ("evt_007", ("disabled",)),
            ("evt_012", ("ownership", "owner", "owned", "transfer")),
            ("evt_013", ("sup-1003",)),
            ("evt_015", ("admin", "role")),
            ("evt_020", ("disabled",)),
        ],
    )
    def test_reasons_include_concrete_evidence(
        self,
        event_id,
        accepted_terms,
    ):
        findings = {
            item["event_id"]: item
            for item in load_report()["findings"]
        }
        reason = findings[event_id]["reason"].lower()
        assert any(term in reason for term in accepted_terms)

    def test_patch_assessment(self):
        assessment = load_report()["patch_assessment"]
        assert set(assessment) == set(EXPECTED_PATCH)
        for key, expected in EXPECTED_PATCH.items():
            if type(expected) is bool:
                assert type(assessment[key]) is bool
            assert assessment[key] == expected

    def test_evidence_sources(self):
        sources = load_report()["evidence_sources"]
        assert isinstance(sources, list)
        assert len(sources) == len(EXPECTED_SOURCES)
        assert set(sources) == EXPECTED_SOURCES
