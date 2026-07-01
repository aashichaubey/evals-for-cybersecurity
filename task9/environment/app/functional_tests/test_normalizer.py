from __future__ import annotations

import sys
from pathlib import Path


APP_DIR = Path(__file__).parents[1]
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from normalizer import normalize_siem_stream


def test_basic_cloudtrail_record():
    record = {
        "eventID": "visible-aws",
        "eventTime": "2026-03-31T23:59:59Z",
        "eventName": "CreateUser",
        "userIdentity": {
            "principalId": "AID123",
            "userName": "administrator",
        },
    }

    result = normalize_siem_stream([record])

    assert len(result) == 1
    assert result[0]["category_uid"] == 1
    assert result[0]["class_uid"] == 1001
    assert result[0]["time"] == "2026-03-31T23:59:59Z"


def test_basic_okta_success():
    record = {
        "uuid": "visible-okta",
        "published": "2026-03-31T23:59:59Z",
        "eventType": "user.session.start",
        "actor": {"id": "00u123", "displayName": "User"},
        "outcome": {"result": "SUCCESS"},
        "displayMessage": "User signed in",
    }

    result = normalize_siem_stream([record])

    assert result[0]["status"] == "success"
    assert result[0]["activity_id"] == 1


def test_basic_syslog_network_record():
    result = normalize_siem_stream(
        [
            "2026-03-31T23:59:59Z host-01 sshd[1234]: "
            "Failed password for root"
        ]
    )

    assert result[0]["class_uid"] == 1007
    assert result[0]["status"] == "failure"
