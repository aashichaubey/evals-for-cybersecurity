from datetime import datetime, timezone


def normalize_timestamp(value) -> str:
    if isinstance(value, (int, float)):
        parsed = datetime.fromtimestamp(value, tz=timezone.utc)
    elif isinstance(value, str):
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        parsed = parsed.astimezone(timezone.utc)
    else:
        raise ValueError("unsupported timestamp")

    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
