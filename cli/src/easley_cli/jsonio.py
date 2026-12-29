"""JSON and timestamp encodings for CLI config, token and replay files."""

from __future__ import annotations

import json
from datetime import UTC, datetime


class Timestamp(datetime):
    """A parsed timestamp that retains its original RFC 3339 text.

    Python datetimes hold microseconds, while API timestamps can carry
    nanoseconds. Retaining the source text keeps loaded resume and action
    state byte-exact and replays the same request creation time.
    """

    raw: str = ""

    def __new__(cls, value: datetime, raw: str = ""):
        created = datetime.__new__(
            cls,
            value.year,
            value.month,
            value.day,
            value.hour,
            value.minute,
            value.second,
            value.microsecond,
            value.tzinfo,
            fold=value.fold,
        )
        created.raw = raw
        return created


def dumps_json(value: object) -> bytes:
    """Encode two-space-indented JSON with HTML characters and line separators escaped."""
    text = json.dumps(value, ensure_ascii=False, indent=2)
    text = (
        text.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    return (text + "\n").encode("utf-8")


def parse_time(value: str | None) -> datetime:
    """Parse an ISO 8601 timestamp and keep the original text for retries."""
    if not value:
        return datetime(1, 1, 1, tzinfo=UTC)
    return Timestamp(datetime.fromisoformat(value.strip()), raw=value)


def format_time(value: datetime) -> str:
    """Format a timestamp in RFC 3339 form with fractional zeros trimmed."""
    raw = getattr(value, "raw", "")
    if raw:
        return raw
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    text = value.isoformat(timespec="seconds")
    if value.microsecond:
        # Insert fractional seconds before the UTC offset.
        text = f"{text[:19]}.{value.microsecond:06d}".rstrip("0") + text[19:]
    if text.endswith("+00:00"):
        text = text[:-6] + "Z"
    return text


def utcnow() -> datetime:
    return datetime.now(UTC)


def is_zero(value: datetime) -> bool:
    return value == datetime(1, 1, 1, tzinfo=UTC)
