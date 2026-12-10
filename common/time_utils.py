from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Optional

IST_TIMEZONE = timezone(timedelta(hours=5, minutes=30), name="IST")


def parse_timestamp_to_utc(raw_ts: Any) -> Optional[datetime]:
    if not raw_ts:
        return None
    if isinstance(raw_ts, datetime):
        if raw_ts.tzinfo is None:
            return raw_ts.replace(tzinfo=timezone.utc)
        return raw_ts.astimezone(timezone.utc)

    s = str(raw_ts).strip()
    if not s or s in ("—", "-", "None", "never", "Never"):
        return None

    cleaned = s.rstrip("Z")
    if "+00:00" in cleaned:
        cleaned = cleaned.replace("+00:00", "")

    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d",
        "%H:%M:%S.%f",
        "%H:%M:%S",
        "%H:%M",
    ):
        try:
            dt = datetime.strptime(cleaned, fmt)
            if "%Y" not in fmt:
                today = datetime.now(timezone.utc).date()
                dt = dt.replace(year=today.year, month=today.month, day=today.day)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def convert_utc_to_ist(raw_ts: Any) -> Optional[datetime]:
    dt_utc = parse_timestamp_to_utc(raw_ts)
    if dt_utc is None:
        return None
    return dt_utc.astimezone(IST_TIMEZONE)


def format_ist_time_12h(raw_ts: Any, fallback: str = "—") -> str:
    if not raw_ts or str(raw_ts).strip() in ("—", "-", "None", "never", "Never"):
        return fallback
    dt_ist = convert_utc_to_ist(raw_ts)
    if dt_ist is None:
        return str(raw_ts)
    return dt_ist.strftime("%I:%M:%S %p")


def format_ist_datetime_12h(raw_ts: Any, fallback: str = "—") -> str:
    if not raw_ts or str(raw_ts).strip() in ("—", "-", "None", "never", "Never"):
        return fallback
    dt_ist = convert_utc_to_ist(raw_ts)
    if dt_ist is None:
        return str(raw_ts)
    return dt_ist.strftime("%d-%m-%Y, %I:%M:%S %p")


def format_ist_hour_bucket_12h(hour_bucket_str: str) -> str:
    dt_ist = convert_utc_to_ist(hour_bucket_str)
    if dt_ist is not None:
        return dt_ist.strftime("%I:%M %p")
    return hour_bucket_str
