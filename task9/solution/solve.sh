#!/bin/bash
set -e

cat > /app/source_detection.py <<'PYTHON'
from __future__ import annotations


def identify_source(item: object) -> str:
    if isinstance(item, str):
        return "syslog"
    if not isinstance(item, dict):
        raise ValueError("log item must be a dictionary or syslog string")

    is_cloudtrail = "userIdentity" in item and "eventName" in item
    is_okta = "eventType" in item and "outcome" in item
    if is_cloudtrail == is_okta:
        raise ValueError("unrecognized or ambiguous dictionary log source")
    return "cloudtrail" if is_cloudtrail else "okta"
PYTHON

cat > /app/timestamp_utils.py <<'PYTHON'
from __future__ import annotations

from datetime import datetime, timezone
import re


NUMERIC = re.compile(r"^[+-]?\d+(?:\.\d+)?$")


def normalize_timestamp(value: object) -> str:
    if isinstance(value, bool):
        raise ValueError("boolean is not a valid timestamp")

    try:
        if isinstance(value, (int, float)):
            seconds = float(value)
            if abs(seconds) >= 1_000_000_000_000:
                seconds /= 1000
            parsed = datetime.fromtimestamp(seconds, tz=timezone.utc)
        elif isinstance(value, str):
            text = value.strip()
            if not text:
                raise ValueError("timestamp is empty")
            if NUMERIC.fullmatch(text):
                seconds = float(text)
                if abs(seconds) >= 1_000_000_000_000:
                    seconds /= 1000
                parsed = datetime.fromtimestamp(seconds, tz=timezone.utc)
            else:
                iso_value = text[:-1] + "+00:00" if text.endswith("Z") else text
                parsed = datetime.fromisoformat(iso_value)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                parsed = parsed.astimezone(timezone.utc)
        else:
            raise ValueError("unsupported timestamp type")
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError(f"invalid timestamp: {value!r}") from exc

    return parsed.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
PYTHON

cat > /app/redaction.py <<'PYTHON'
from __future__ import annotations

import re


EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
SENSITIVE_KEY = re.compile(
    r"(?:authorization|api[_-]?key|access[_-]?key|token|secret)",
    re.I,
)
BEARER = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.I)
ASSIGNED_SECRET = re.compile(
    r"\b(?:authorization|api[_-]?key|access[_-]?key|token|secret)"
    r"\b\s*[:=]\s*(?:Bearer\s+)?[^\s,;}\]]+",
    re.I,
)
AWS_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")


def redact_text(value: object) -> str:
    text = str(value)
    text = EMAIL.sub("[REDACTED_EMAIL]", text)
    text = BEARER.sub("[REDACTED_SECRET]", text)
    text = ASSIGNED_SECRET.sub("[REDACTED_SECRET]", text)
    return AWS_ACCESS_KEY.sub("[REDACTED_SECRET]", text)


def redact_value(value: object) -> object:
    if isinstance(value, dict):
        return {
            key: (
                "[REDACTED_SECRET]"
                if SENSITIVE_KEY.search(str(key))
                else redact_value(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value
PYTHON

cat > /app/normalizer.py <<'PYTHON'
from __future__ import annotations

from copy import deepcopy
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
    r"(?P<process>[\w.-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.+)$"
)


def _required_string(mapping: dict, key: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"missing critical field: {key}")
    return value


def _cloudtrail(item: dict) -> tuple[dict, tuple]:
    event_id = _required_string(item, "eventID")
    event_name = _required_string(item, "eventName")
    identity = item.get("userIdentity")
    if not isinstance(identity, dict):
        raise ValueError("missing critical field: userIdentity")

    actor_id = identity.get("principalId") or identity.get("arn")
    if not isinstance(actor_id, str) or not actor_id:
        raise ValueError("missing CloudTrail actor identity")
    issuer = identity.get("sessionContext", {}).get("sessionIssuer", {})
    actor_name = (
        identity.get("userName")
        or issuer.get("userName")
        or identity.get("arn")
        or actor_id
    )
    timestamp = normalize_timestamp(item.get("eventTime"))
    activities = MAPPINGS["aws_account_change_activities"]

    if event_name in activities:
        category_uid, class_uid = 1, 1001
        activity_id = activities[event_name]
    else:
        category_uid, class_uid, activity_id = 6, 6003, 99

    message = event_name
    if "requestParameters" in item:
        redacted_parameters = redact_value(item["requestParameters"])
        message += ": " + json.dumps(
            redacted_parameters,
            sort_keys=True,
            separators=(",", ":"),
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
    return record, ("cloudtrail", event_id, timestamp, actor_id)


def _okta(item: dict) -> tuple[dict, tuple]:
    event_id = _required_string(item, "uuid")
    event_type = _required_string(item, "eventType")
    timestamp = normalize_timestamp(item.get("published"))
    actor = item.get("actor")
    outcome = item.get("outcome")
    if not isinstance(actor, dict) or not isinstance(outcome, dict):
        raise ValueError("missing critical Okta actor or outcome")

    actor_id = actor.get("id")
    if not isinstance(actor_id, str) or not actor_id:
        raise ValueError("missing Okta actor id")
    actor_name = (
        actor.get("displayName")
        or actor.get("alternateId")
        or actor_id
    )
    result = str(outcome.get("result", "")).upper()
    if result == "SUCCESS":
        activity_id, status = 1, "success"
    elif result == "FAILURE":
        activity_id, status = 2, "failure"
    else:
        activity_id, status = 99, "unknown"

    record = {
        "category_uid": 3,
        "class_uid": 3001,
        "activity_id": activity_id,
        "time": timestamp,
        "actor": {
            "id": redact_text(actor_id),
            "name": redact_text(actor_name),
        },
        "status": status,
        "message": redact_text(item.get("displayMessage") or event_type),
    }
    return record, ("okta", event_id, timestamp, actor_id)


def _syslog(item: str) -> tuple[dict, tuple]:
    match = SYSLOG_RE.fullmatch(item)
    if not match:
        raise ValueError("invalid syslog format")

    values = match.groupdict()
    timestamp = normalize_timestamp(values["timestamp"])
    message = values["message"]
    lowered = f"{values['process']} {message}".lower()
    is_network = any(
        keyword in lowered
        for keyword in MAPPINGS["syslog_network_keywords"]
    )
    actor_id = values["hostname"]
    if values["pid"]:
        actor_id += f":{values['pid']}"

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
    if not isinstance(log_batch, list):
        raise TypeError("log_batch must be a list")
    if dlq_sink is None:
        dlq_sink = []

    normalized = []
    seen = set()
    for item in log_batch:
        try:
            source = identify_source(item)
            if source == "cloudtrail":
                record, fingerprint = _cloudtrail(item)
            elif source == "okta":
                record, fingerprint = _okta(item)
            else:
                record, fingerprint = _syslog(item)

            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            normalized.append(record)
        except Exception as exc:
            dlq_sink.append({
                "raw": deepcopy(item),
                "_error": str(exc) or type(exc).__name__,
            })

    return normalized
PYTHON
