"""Report periods in local time (WIB = UTC+7 by default, no daylight saving).

All Netskope timestamps are Unix seconds; these helpers turn a report month or a
day into [start, end) Unix ranges in the configured local offset.
"""
from __future__ import annotations

import re
import time
from datetime import date, datetime, timedelta, timezone

DAY = 86400
MONTH_RE = re.compile(r"^(20\d\d)-(0[1-9]|1[0-2])$")
MONTHS_ID = ("Januari", "Februari", "Maret", "April", "Mei", "Juni", "Juli", "Agustus",
             "September", "Oktober", "November", "Desember")


def tz(offset_h: int) -> timezone:
    return timezone(timedelta(hours=offset_h))


def parse_month(s: str) -> tuple[int, int] | None:
    m = MONTH_RE.match((s or "").strip())
    return (int(m.group(1)), int(m.group(2))) if m else None


def month_bounds(month: str, offset_h: int) -> tuple[int, int]:
    """'2026-10' -> (1 Oct 00:00, 1 Nov 00:00) local, as Unix seconds."""
    y, m = parse_month(month)
    start = datetime(y, m, 1, tzinfo=tz(offset_h))
    end = datetime(y + (m == 12), m % 12 + 1, 1, tzinfo=tz(offset_h))
    return int(start.timestamp()), int(end.timestamp())


def day_bounds(day: str, offset_h: int) -> tuple[int, int]:
    d = date.fromisoformat(day)
    start = datetime(d.year, d.month, d.day, tzinfo=tz(offset_h))
    return int(start.timestamp()), int(start.timestamp()) + DAY


def days_of_month(month: str) -> list[str]:
    y, m = parse_month(month)
    d = date(y, m, 1)
    out = []
    while d.month == m:
        out.append(d.isoformat())
        d += timedelta(days=1)
    return out


def local_today(offset_h: int, now: float | None = None) -> date:
    return datetime.fromtimestamp(now if now is not None else time.time(), tz(offset_h)).date()


def previous_month(month: str) -> str:
    y, m = parse_month(month)
    return f"{y - (m == 1)}-{(m - 2) % 12 + 1:02d}"


def last_full_month(offset_h: int, now: float | None = None) -> str:
    t = local_today(offset_h, now)
    return previous_month(f"{t.year}-{t.month:02d}")


def fmt_dt(ts: int | None, offset_h: int, with_time: bool = True) -> str:
    """dd-mm-yyyy hh:mm, as the template writes dates."""
    if not ts:
        return "-"
    d = datetime.fromtimestamp(ts, tz(offset_h))
    return d.strftime("%d-%m-%Y %H:%M") if with_time else d.strftime("%d-%m-%Y")


def tz_label(offset_h: int) -> str:
    return {7: "WIB", 8: "WITA", 9: "WIT"}.get(offset_h, f"UTC{offset_h:+d}")


def month_label(month: str) -> str:
    y, m = parse_month(month)
    return f"{MONTHS_ID[m - 1]} {y}"
