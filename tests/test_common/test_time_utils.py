from __future__ import annotations

from datetime import datetime, timezone

from common.time_utils import (
    IST_TIMEZONE,
    convert_utc_to_ist,
    format_ist_datetime_12h,
    format_ist_hour_bucket_12h,
    format_ist_time_12h,
    parse_timestamp_to_utc,
)


def test_parse_iso_with_z() -> None:
    dt = parse_timestamp_to_utc("2026-11-04T02:21:05.123Z")
    assert dt is not None
    assert dt.tzinfo == timezone.utc
    assert dt.hour == 2
    assert dt.minute == 21
    assert dt.second == 5


def test_convert_utc_to_ist_offset() -> None:
    dt_ist = convert_utc_to_ist("2026-11-04T02:21:05.123Z")
    assert dt_ist is not None
    assert dt_ist.tzinfo == IST_TIMEZONE
    assert dt_ist.hour == 7
    assert dt_ist.minute == 51
    assert dt_ist.second == 5


def test_format_ist_time_12h_am_pm() -> None:
    res_am = format_ist_time_12h("2026-11-04T02:21:05.123Z")
    assert res_am == "07:51:05 AM"

    res_pm = format_ist_time_12h("2026-11-04T14:00:00Z")
    assert res_pm == "07:30:00 PM"

    res_noon = format_ist_time_12h("2026-11-04T06:30:00Z")
    assert res_noon == "12:00:00 PM"

    res_mid = format_ist_time_12h("2026-11-04T18:30:00Z")
    assert res_mid == "12:00:00 AM"


def test_format_ist_datetime_12h() -> None:
    res = format_ist_datetime_12h("2026-11-04T02:21:05.123Z")
    assert res == "04-11-2026, 07:51:05 AM"


def test_format_ist_hour_bucket_12h() -> None:
    bucket_str = "2026-11-04T02:00:00"
    res = format_ist_hour_bucket_12h(bucket_str)
    assert res == "07:30 AM"

    res_pm = format_ist_hour_bucket_12h("2026-11-04T09:00:00")
    assert res_pm == "02:30 PM"


def test_fallback_and_invalid_inputs() -> None:
    assert format_ist_time_12h(None) == "—"
    assert format_ist_time_12h("") == "—"
    assert format_ist_time_12h("—") == "—"
    assert format_ist_time_12h("not_a_time") == "not_a_time"
    assert format_ist_datetime_12h(None) == "—"
