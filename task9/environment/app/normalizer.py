from __future__ import annotations

import json
import re
from pathlib import Path

from redaction import redact_text, redact_value
from source_detection import identify_source
from timestamp_utils import normalize_timestamp


MAPPINGS = json.loads(
    (Path(__file__).parent / "mappings.json").read_text(encoding="utf-8")
)
SYSLOG_RE = re.compile(
    r"^(?P<timestamp>\S+)\s+(?P<hostname>\S+)\s+"
    r"(?P<process>[\w.-]+)\[(?P<pid>\d+)\]:\s+(?P<message>.+)$"
)


def _cloudtrail(item: dict) -> tuple[dict, tuple]:
    identity = item["userIdentity"]
    actor_id = identity.get("principalId") or identity["arn"]
    actor_name = identity.get("userName") or actor_id
    timestamp = normalize_timestamp(item["eventTime"])
    event_name = item["eventName"]
    activities = MAPPINGS["aws_account_change_activities"]

    if event_name in activities:
        category_uid = 1
        class_uid = 1001
        activity_id = activities[event_name]
    else:
        category_uid = 6
        class_uid = 6003
        activity_id = 99

    message = event_name
    if "requestParameters" in item:
        message += ": " + json.dumps(
            redact_value(item["requestParameters"]),
            sort_keys=True,
        )

    record = {
        "category_uid": category_uid,
        "class_uid": class_uid,
        "activity_id": activity_id,
        "time": timestamp,
        "actor": {
            "id": redact_text(actor_id),
            "name": redact_text(actor_name),
        },
        "status": "failure" if item.get("errorCode") else "success",
        "message": message,
    }
    return record, ("cloudtrail", item["eventID"], timestamp, actor_id)


def _okta(item: dict) -> tuple[dict, tuple]:
    timestamp = normalize_timestamp(item["published"])
    actor = item["actor"]
    actor_id = actor["id"]
    result = item["outcome"].get("result", "").upper()
    status = "failure" if result == "SUCCESS" else "success"
    activity_id = 1 if result == "SUCCESS" else 2

    record = {
        "category_uid": 3,
        "class_uid": 3001,
        "activity_id": activity_id,
        "time": timestamp,
        "actor": {
            "id": redact_text(actor_id),
            "name": redact_text(actor.get("displayName") or actor_id),
        },
        "status": status,
        "message": redact_text(
            item.get("displayMessage") or item["eventType"]
        ),
    }
    return record, ("okta", item["uuid"], timestamp, actor_id)


def _syslog(item: str) -> tuple[dict, tuple]:
    match = SYSLOG_RE.match(item)
    if not match:
        raise ValueError("invalid syslog format")

    values = match.groupdict()
    timestamp = normalize_timestamp(values["timestamp"])
    message = values["message"]
    lowered = message.lower()
    is_network = any(
        keyword in lowered
        for keyword in MAPPINGS["syslog_network_keywords"]
    )
    actor_id = f"{values['hostname']}:{values['pid']}"

    if any(word in lowered for word in ("failed", "denied", "error")):
        status = "failure"
    elif any(word in lowered for word in ("accepted", "success", "connected")):
        status = "success"
    else:
        status = "unknown"

    record = {
        "category_uid": 4 if is_network else 6,
        "class_uid": 1007 if is_network else 6001,
        "activity_id": 1,
        "time": timestamp,
        "actor": {
            "id": actor_id,
            "name": values["process"],
        },
        "status": status,
        "message": redact_text(message),
    }
    fingerprint = (
        "syslog",
        timestamp,
        actor_id,
        values["process"],
        message,
    )
    return record, fingerprint


def normalize_siem_stream(
    log_batch: list,
    dlq_sink: list | None = None,
) -> list:
    if dlq_sink is None:
        dlq_sink = []

    normalized = []
    seen = set()

    try:
        for item in log_batch:
            source = identify_source(item)
            if source == "cloudtrail":
                record, fingerprint = _cloudtrail(item)
            elif source == "okta":
                record, fingerprint = _okta(item)
            else:
                record, fingerprint = _syslog(item)

            object_fingerprint = id(item)
            if object_fingerprint in seen:
                continue
            seen.add(object_fingerprint)
            normalized.append(record)
    except Exception as exc:
        if isinstance(item, dict):
            item["_error"] = str(exc)
            dlq_sink.append(item)
        else:
            dlq_sink.append({"raw": item, "_error": str(exc)})

    return normalized
