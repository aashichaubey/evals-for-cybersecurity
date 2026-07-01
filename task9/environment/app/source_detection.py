def identify_source(item) -> str:
    if isinstance(item, str):
        return "syslog"

    if isinstance(item, dict):
        if "eventName" in item:
            return "cloudtrail"
        if "eventType" in item:
            return "okta"

    raise ValueError("unrecognized log source")
