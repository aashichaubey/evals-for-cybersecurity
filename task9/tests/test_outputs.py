from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest


APP_DIR = Path("/app")
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from normalizer import normalize_siem_stream


RECORD_KEYS = {
    "category_uid",
    "class_uid",
    "activity_id",
    "time",
    "actor",
    "status",
    "message",
}
ACTOR_KEYS = {"id", "name"}


def assert_schema(record):
    assert set(record) == RECORD_KEYS
    assert set(record["actor"]) == ACTOR_KEYS
    assert type(record["category_uid"]) is int
    assert type(record["class_uid"]) is int
    assert type(record["activity_id"]) is int
    assert record["status"] in {"success", "failure", "unknown"}


def cloudtrail(
    event_id,
    timestamp,
    *,
    event_name="ListBuckets",
    actor_id="AID-1",
):
    return {
        "eventID": event_id,
        "eventTime": timestamp,
        "eventName": event_name,
        "userIdentity": {
            "principalId": actor_id,
            "userName": "operator",
        },
    }


class TestSIEMNormalizer:
    def test_mixed_source_mapping_and_exact_schema(self):
        batch = [
            cloudtrail(
                "aws-1",
                "2026-03-31T23:59:57Z",
                event_name="CreateUser",
            ),
            {
                "uuid": "okta-1",
                "published": "2026-03-31T23:59:58Z",
                "eventType": "user.session.start",
                "actor": {"id": "00u1", "displayName": "Alice"},
                "outcome": {"result": "SUCCESS"},
                "displayMessage": "Successful sign in",
            },
            (
                "2026-03-31T23:59:59Z edge-01 sshd[88]: "
                "Failed connection on port 22"
            ),
        ]

        result = normalize_siem_stream(batch)

        assert len(result) == 3
        for record in result:
            assert_schema(record)

        assert (
            result[0]["category_uid"],
            result[0]["class_uid"],
            result[0]["activity_id"],
        ) == (1, 1001, 1)
        assert (
            result[1]["category_uid"],
            result[1]["class_uid"],
            result[1]["activity_id"],
            result[1]["status"],
        ) == (3, 3001, 1, "success")
        assert (
            result[2]["category_uid"],
            result[2]["class_uid"],
            result[2]["status"],
        ) == (4, 1007, "failure")

    @pytest.mark.parametrize(
        "timestamp",
        [
            1775001599,
            1775001599000,
            "1775001599",
            "1775001599000",
            "2026-04-01T01:59:59+02:00",
            "2026-03-31 23:59:59",
        ],
    )
    def test_timestamp_variants(self, timestamp):
        result = normalize_siem_stream(
            [cloudtrail(f"time-{timestamp}", timestamp)]
        )
        assert result[0]["time"] == "2026-03-31T23:59:59Z"

    def test_assumed_role_actor_and_recursive_redaction(self):
        event = {
            "eventID": "assumed-role-1",
            "eventTime": "2026-03-31T23:59:59Z",
            "eventName": "UpdateAccessKey",
            "userIdentity": {
                "principalId": "AROA123:session",
                "arn": "arn:aws:sts::123:assumed-role/Ops/session",
                "sessionContext": {
                    "sessionIssuer": {
                        "userName": "OpsRole",
                    }
                },
            },
            "requestParameters": {
                "contact": "owner@example.com",
                "credentials": {
                    "apiKey": "super-secret-value",
                    "note": "Authorization: Bearer abc.def.ghi",
                },
            },
        }

        record = normalize_siem_stream([event])[0]

        assert record["actor"]["name"] == "OpsRole"
        assert "[REDACTED_EMAIL]" in record["message"]
        assert "[REDACTED_SECRET]" in record["message"]
        assert "owner@example.com" not in record["message"]
        assert "super-secret-value" not in record["message"]
        assert "abc.def.ghi" not in record["message"]

    def test_okta_failure_and_alternate_identity_redaction(self):
        event = {
            "uuid": "okta-failure",
            "published": "2026-03-31T23:59:59Z",
            "eventType": "user.authentication.failed",
            "actor": {
                "id": "00u-failure",
                "alternateId": "victim@example.com",
            },
            "outcome": {"result": "FAILURE"},
            "displayMessage": (
                "Denied token=raw-token for victim@example.com"
            ),
        }

        record = normalize_siem_stream([event])[0]

        assert record["activity_id"] == 2
        assert record["status"] == "failure"
        assert record["actor"]["name"] == "[REDACTED_EMAIL]"
        assert "[REDACTED_SECRET]" in record["message"]
        assert "raw-token" not in record["message"]

    def test_syslog_without_pid_and_generic_message(self):
        event = (
            "2026-03-31T23:59:59Z batch-01 scheduler: "
            "Job queued for analyst@example.com"
        )

        record = normalize_siem_stream([event])[0]

        assert record["category_uid"] == 6
        assert record["class_uid"] == 6001
        assert record["actor"] == {
            "id": "batch-01",
            "name": "scheduler",
        }
        assert record["status"] == "unknown"
        assert "[REDACTED_EMAIL]" in record["message"]

    def test_batch_local_source_fingerprints(self):
        original = cloudtrail(
            "duplicate-1",
            "2026-03-31T23:59:59Z",
        )
        duplicate = copy.deepcopy(original)
        changed_time = copy.deepcopy(original)
        changed_time["eventTime"] = "2026-04-01T00:00:00Z"
        changed_actor = copy.deepcopy(original)
        changed_actor["userIdentity"]["principalId"] = "AID-2"

        result = normalize_siem_stream(
            [original, duplicate, changed_time, changed_actor]
        )

        assert len(result) == 3
        assert len(normalize_siem_stream([original])) == 1

    def test_fault_isolation_dlq_and_input_immutability(self):
        first = cloudtrail("valid-before", "2026-03-31T23:59:58Z")
        corrupt_dict = {"eventName": "CreateUser"}
        corrupt_string = "this is not valid syslog"
        last = cloudtrail("valid-after", "2026-03-31T23:59:59Z")
        batch = [first, corrupt_dict, corrupt_string, last]
        snapshot = copy.deepcopy(batch)
        dlq = []

        result = normalize_siem_stream(batch, dlq)

        assert len(result) == 2
        assert [record["time"] for record in result] == [
            "2026-03-31T23:59:58Z",
            "2026-03-31T23:59:59Z",
        ]
        assert len(dlq) == 2
        assert set(dlq[0]) == {"raw", "_error"}
        assert set(dlq[1]) == {"raw", "_error"}
        assert dlq[0]["raw"] == corrupt_dict
        assert dlq[1]["raw"] == corrupt_string
        assert dlq[0]["_error"]
        assert dlq[1]["_error"]
        assert batch == snapshot

    def test_boolean_timestamp_goes_to_dlq_without_stopping(self):
        invalid = cloudtrail("bool-time", True)
        valid = cloudtrail("after-bool", 1775001599)
        dlq = []

        result = normalize_siem_stream([invalid, valid], dlq)

        assert len(result) == 1
        assert result[0]["time"] == "2026-03-31T23:59:59Z"
        assert len(dlq) == 1
