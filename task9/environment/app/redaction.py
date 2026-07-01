import re


EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)


def redact_text(value: str) -> str:
    return EMAIL_RE.sub("[REDACTED_EMAIL]", value)


def redact_value(value):
    if isinstance(value, str):
        return redact_text(value)
    return value
