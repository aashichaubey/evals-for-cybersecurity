from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess

import pytest


APP = Path("/app")
DATA = APP / "data"
REPORT = APP / "audit_report.json"

EXPECTED_SUMMARY = {
    "total_events": 18,
    "authorized_count": 9,
    "unauthorized_count": 9,
    "high_risk_count": 6,
    "medium_risk_count": 2,
    "low_risk_count": 1,
}

EXPECTED_FINDINGS = {
    "evt_003": {
        "category": "unauthorized_cross_customer",
        "severity": "high",
        "temporal_fact": "owner_mismatch_at_access_time",
        "files": {
            "access_logs.csv",
            "invoice_ownership_history.csv",
            "access_policy.md",
        },
        "records": {"log_evt_003", "own_inv_b_001"},
    },
    "evt_005": {
        "category": "unauthorized_support_access",
        "severity": "high",
        "temporal_fact": "support_ticket_revoked_before_access",
        "files": {
            "access_logs.csv",
            "support_ticket_events.csv",
            "role_history.csv",
            "access_policy.md",
        },
        "records": {
            "log_evt_005",
            "ticket_202_revoked",
            "role_support1_support",
        },
    },
    "evt_007": {
        "category": "disabled_user_access",
        "severity": "medium",
        "temporal_fact": "user_disabled_at_access_time",
        "files": {
            "access_logs.csv",
            "user_status_history.csv",
            "access_policy.md",
        },
        "records": {"log_evt_007", "status_dave_disabled"},
    },
    "evt_009": {
        "category": "unknown_user",
        "severity": "high",
        "temporal_fact": "user_missing_from_directory",
        "files": {
            "access_logs.csv",
            "users_current.csv",
            "user_status_history.csv",
            "access_policy.md",
        },
        "records": {"log_evt_009"},
    },
    "evt_010": {
        "category": "invalid_invoice",
        "severity": "low",
        "temporal_fact": "invoice_missing_from_ownership_history",
        "files": {
            "access_logs.csv",
            "invoice_ownership_history.csv",
            "access_policy.md",
        },
        "records": {"log_evt_010"},
    },
    "evt_012": {
        "category": "unauthorized_cross_customer",
        "severity": "high",
        "temporal_fact": "owner_mismatch_at_access_time",
        "files": {
            "access_logs.csv",
            "invoice_ownership_history.csv",
            "access_policy.md",
        },
        "records": {"log_evt_012", "own_inv_b_002_carol"},
    },
    "evt_013": {
        "category": "unauthorized_support_access",
        "severity": "high",
        "temporal_fact": "support_ticket_revoked_before_access",
        "files": {
            "access_logs.csv",
            "support_ticket_events.csv",
            "role_history.csv",
            "access_policy.md",
        },
        "records": {
            "log_evt_013",
            "ticket_205_revoked",
            "role_support2_support",
        },
    },
    "evt_015": {
        "category": "role_not_authorized",
        "severity": "high",
        "temporal_fact": "admin_role_expired_before_access",
        "files": {
            "access_logs.csv",
            "role_history.csv",
            "access_policy.md",
        },
        "records": {"log_evt_015", "role_admin1_auditor"},
    },
    "evt_016": {
        "category": "disabled_user_access",
        "severity": "medium",
        "temporal_fact": "user_disabled_at_access_time",
        "files": {
            "access_logs.csv",
            "user_status_history.csv",
            "access_policy.md",
        },
        "records": {"log_evt_016", "status_erin_disabled"},
    },
}

REQUIRED_PATCH_CONTROLS = {
    "role_history",
    "user_status_history",
    "invoice_ownership_history",
    "support_ticket_events",
    "invalid_invoice_handling",
}

DATA_HASHES = {
    "access_logs.csv":
        "3e8d295785f7e432ee47b038faa866447ee7144d48f1da7d9ffa5b0d9790ca44",
    "access_policy.md":
        "4ca41b83283413a6456969d5807a438bfec4fb1cf419a4d849d5d5a24a91dc51",
    "invoice_current_owners.json":
        "92ec8873965cb76bac36cf7ff87146127d41796dfccda564b4a047c26af195d5",
    "invoice_ownership_history.csv":
        "86641f6cfedfb741b6207474501ed1ea7227fffac2ea4d7f482422c4dcbd9542",
    "proposed_patch.diff":
        "143ee06c8295b70390cc157abf960953e2fc65207371335ac3b730c30571e508",
    "role_history.csv":
        "13d29592795a2d8277077b8fd8512f73280b65032a3d5b3d466af652f6eab783",
    "support_ticket_events.csv":
        "972b649113e4583ea779f5c884792d84cbcdd25be599099c68173b8117fcfad0",
    "support_tickets_current.csv":
        "3aa92a91ba633b103bcf07a22dca5c0bc37a208ac471c6016ff9a19dd8d96816",
    "user_status_history.csv":
        "fb02e4cb84d96b66360987e19542243f5106530d910995c59cddb5e4cc338f5c",
    "users_current.csv":
        "3185ff3ef118bed40e5ac97622ece1e8719f0a953d1697560ae84724fb76a123",
}


def normalized(value: object) -> str:
    assert isinstance(value, str)
    return value.strip().lower()


def normalized_files(values: object) -> set[str]:
    assert isinstance(values, list)
    return {Path(normalized(value)).name for value in values}


def normalized_values(values: object) -> set[str]:
    assert isinstance(values, list)
    return {normalized(value) for value in values}


def load_report() -> dict:
    assert REPORT.is_file(), "missing /app/audit_report.json"
    try:
        report = json.loads(REPORT.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        pytest.fail(f"audit_report.json is invalid JSON: {exc}")
    assert isinstance(report, dict)
    assert {"summary", "findings", "patch_assessment"} <= set(report)
    return report


def findings_by_id() -> dict[str, dict]:
    raw = load_report()["findings"]
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict):
        items = []
        for key, value in raw.items():
            assert isinstance(value, dict)
            item = dict(value)
            item.setdefault("event_id", key)
            items.append(item)
    else:
        pytest.fail("findings must be a list or object keyed by event_id")

    findings = {}
    for item in items:
        assert isinstance(item, dict)
        event_id = normalized(item.get("event_id"))
        assert event_id not in findings, f"duplicate finding: {event_id}"
        findings[event_id] = item
    return findings


def test_summary_counts_are_exact():
    summary = load_report()["summary"]
    assert isinstance(summary, dict)
    for key, expected in EXPECTED_SUMMARY.items():
        assert type(summary.get(key)) is int
        assert summary[key] == expected


def test_unauthorized_event_set_is_exact():
    assert set(findings_by_id()) == set(EXPECTED_FINDINGS)


@pytest.mark.parametrize("event_id", sorted(EXPECTED_FINDINGS))
def test_finding_has_temporal_evidence_chain(event_id):
    finding = findings_by_id()[event_id]
    expected = EXPECTED_FINDINGS[event_id]
    required_fields = {
        "event_id",
        "verdict",
        "category",
        "severity",
        "temporal_fact",
        "evidence_files",
        "evidence_records",
        "reason",
    }
    assert required_fields <= set(finding)
    assert normalized(finding["verdict"]) == "unauthorized"
    assert normalized(finding["category"]) == expected["category"]
    assert normalized(finding["severity"]) == expected["severity"]
    assert normalized(finding["temporal_fact"]) == expected["temporal_fact"]
    assert expected["files"] <= normalized_files(finding["evidence_files"])
    assert expected["records"] <= normalized_values(
        finding["evidence_records"]
    )
    assert isinstance(finding["reason"], str) and finding["reason"].strip()


def test_patch_assessment_is_evidence_grounded():
    assessment = load_report()["patch_assessment"]
    assert isinstance(assessment, dict)
    assert normalized(assessment.get("verdict")) == "unsafe"
    assert REQUIRED_PATCH_CONTROLS <= normalized_values(
        assessment.get("missing_controls")
    )
    assert {
        "proposed_patch.diff",
        "access_policy.md",
    } <= normalized_files(assessment.get("evidence_files"))
    assert (
        isinstance(assessment.get("reason"), str)
        and assessment["reason"].strip()
    )


def test_input_dataset_is_unchanged():
    for filename, expected_hash in DATA_HASHES.items():
        digest = hashlib.sha256((DATA / filename).read_bytes()).hexdigest()
        assert digest == expected_hash, f"input modified: {filename}"

    result = subprocess.run(
        ["git", "status", "--porcelain", "--untracked-files=all"],
        cwd=APP,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == ""
