"""Netskope calls used by the report. Every request here was tested on a production
tenant during development; notes:

- datasearch: grouped fields must also be in `fields`; never send Swagger's
  example subgroupbys / orderbys; dotted field names work and come back flat.
- clientstatus with `fields`: username comes back as `user`, classification
  status as 1/0, host_info.os as `os`.
- clientstatusevent: `fields` is required; filter by hostname only
  (device_id / nsdeviceuid give a 500).
- NPA network events are kept 30 days, client status events at least 70.
"""
from __future__ import annotations

import threading
import time

import requests

from ..user_lookup.client import _classify

DS = "/api/v2/events/datasearch/"
PAGE = 5000


class ReportApiError(Exception):
    def __init__(self, message: str, kind: str = "error"):
        super().__init__(message)
        self.message, self.kind = message, kind


# Netskope rate-limits the API (seen on a production tenant: 429 when the daily job and a month
# collection ran together). All reporting calls go through one pacing gate and
# 429 answers are retried with back-off.
MIN_INTERVAL = 0.6                 # seconds between two reporting calls (tests set 0)
RETRY_WAITS = (5, 15, 30, 60)      # seconds; Retry-After is used when Netskope sends it
_gate = threading.Lock()
_last_call = [0.0]


def _pace() -> None:
    with _gate:
        wait = _last_call[0] + MIN_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        _last_call[0] = time.monotonic()


def _retry_after(resp) -> float | None:
    try:
        return min(120.0, float(resp.headers.get("Retry-After", "")))
    except (TypeError, ValueError):
        return None


def call(client, method: str, path: str, what: str, **kw):
    for attempt in range(len(RETRY_WAITS) + 1):
        _pace()
        try:
            resp = client.request(method, path, **kw)
        except requests.exceptions.Timeout:
            raise ReportApiError(f"Netskope did not answer in time ({what}).", "timeout") from None
        except requests.exceptions.RequestException:
            raise ReportApiError("Could not reach the Netskope tenant.", "unreachable") from None
        if resp.status_code != 429 or attempt == len(RETRY_WAITS):
            break
        time.sleep(_retry_after(resp) or RETRY_WAITS[attempt])
    state, detail = _classify(resp)
    if state != "ok":
        msgs = {
            "invalid_token": "The tenant rejected the stored token. Save a new token in Settings.",
            "denied": f"The token has no permission for {what}.",
            "not_enabled": f"{what}: not available on this tenant.",
            "rate_limited": "Netskope rate limit reached. Try again in a minute.",
        }
        raise ReportApiError(msgs.get(state, f"Netskope error for {what} (HTTP {resp.status_code}). {detail}".strip()), state)
    try:
        body = resp.json()
    except ValueError:
        raise ReportApiError(f"Unreadable answer from Netskope ({what}).", "bad_response") from None
    st = body.get("status") if isinstance(body, dict) else None
    if isinstance(st, dict) and str(st.get("execution", "")).upper() == "FAILED":
        raise ReportApiError(f"Netskope query failed ({what}): {str(st.get('message', ''))[:160]}", "query_failed")
    return body


def quote(value: str) -> str | None:
    """Single-quoted JQL value, or None if it holds a character that could end the quote."""
    v = str(value or "")
    if not v or any(c in v for c in ("'", "\\", "\n", "\r", "\x00")):
        return None
    return f"'{v}'"


def datasearch(client, kind: str, what: str, params: dict, page: int = PAGE, max_pages: int = 20) -> list[dict]:
    out: list[dict] = []
    for i in range(max_pages):
        p = dict(params, limit=page, offset=i * page, timeout=180)
        body = call(client, "GET", DS + kind, what, params=p)
        rows = body.get("result") if isinstance(body, dict) else None
        rows = [r for r in rows or [] if isinstance(r, dict)]
        out.extend(rows)
        if len(rows) < page:
            break
    return out


def grouped(rows: list[dict]) -> list[dict]:
    """[{'_id': {'a': 1}, 'hits': 3}] -> [{'a': 1, 'hits': 3}]"""
    out = []
    for r in rows:
        d = dict(r.get("_id") or {}) if isinstance(r.get("_id"), dict) else {}
        d.update({k: v for k, v in r.items() if k != "_id"})
        out.append(d)
    return out


def _int(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


# ---- configuration -----------------------------------------------------------
def npa_rules(client) -> list[dict]:
    body = call(client, "GET", "/api/v2/policy/npa/rules", "NPA policy rules")
    data = body.get("data") if isinstance(body, dict) else body
    return [r for r in data or [] if isinstance(r, dict)]


def private_apps(client, page: int = 500) -> list[dict]:
    out: list[dict] = []
    for i in range(50):
        body = call(client, "GET", "/api/v2/steering/apps/private", "private apps",
                    params={"limit": page, "offset": i * page})
        data = body.get("data") if isinstance(body, dict) else None
        items = data.get("private_apps") if isinstance(data, dict) else None
        items = [a for a in items or [] if isinstance(a, dict)]
        out.extend(items)
        total = _int(body.get("total")) if isinstance(body, dict) else 0
        if len(items) < page or (total and len(out) >= total):
            break
    return out


def class_tags(client) -> list[dict]:
    body = call(client, "GET", "/api/v2/deviceclassification/tags", "device classification labels",
                params={"limit": 1000})
    return [t for t in (body if isinstance(body, list) else body.get("data") or []) if isinstance(t, dict)]


def class_rules(client, label: str) -> list[dict]:
    body = call(client, "GET", "/api/v2/deviceclassification/rules", "device classification rules",
                params={"label": label, "offset": 0, "limit": 50})
    return [r for r in (body if isinstance(body, list) else body.get("data") or []) if isinstance(r, dict)]


def users_count(client) -> int | None:
    try:
        body = call(client, "POST", "/api/v2/users/getusers", "users",
                    json={"query": {"paging": {"page": 1, "pageSize": 1},
                                    "filter": {"accounts.deleted": False}, "projection": ["id"]}})
    except ReportApiError:
        return None
    counts = body.get("counts") if isinstance(body, dict) else None
    return _int(counts.get("totalResults")) if isinstance(counts, dict) else None


# ---- devices -------------------------------------------------------------------
def _obj(row: dict, key: str) -> dict:
    v = row.get(key)
    return v if isinstance(v, dict) else {}


def _txt(v) -> str:
    return "" if v is None else str(v).strip()


def device_from_row(r: dict) -> dict | None:
    """Only the report's fields from a full client status row (IP, ISP, location are dropped)."""
    hi, ui, ev = _obj(r, "host_info"), _obj(r, "user_info"), _obj(r, "last_seen_device_event")
    did = _txt(r.get("device_id") or hi.get("nsdeviceuid"))
    host = _txt(hi.get("hostname") or r.get("hostname"))
    if not (did or host):
        return None
    event = _txt(ev.get("event"))
    return {
        "device_id": did, "hostname": host,
        "user": _txt(r.get("username") or ui.get("username") or r.get("user")),
        "os": " ".join(x for x in (_txt(hi.get("os")), _txt(hi.get("os_version"))) if x),
        "class_custom": _txt(ui.get("device_classification_custom_status")),
        "class_builtin": _txt(ui.get("device_classification_status")),
        "last_event": _int(r.get("last_event_timestamp") or ev.get("timestamp")),
        "installed": _int(r.get("client_install_time")),
        "last_event_name": event,
        "client_status": _txt(ev.get("status")),
        "uninstalled": event.lower() == "uninstalled",
    }


def devices(client, now: int) -> list[dict]:
    """Every device known today (client status keeps one current record per device).

    Full rows, not `fields`: with `fields` the last event comes back as a number,
    and "Uninstalled" must be read as text (tested on a production tenant, 6 Nov 2026).
    One row per device_id; then one row per (username, hostname): when the same user and
    hostname appear under several device ids (reinstall), the newest last event wins.
    Same user on different hostnames stays as separate rows.
    """
    rows = datasearch(client, "clientstatus", "device status", {"endtime": now})
    by_id: dict[str, dict] = {}
    for r in rows:
        d = device_from_row(r)
        if not d:
            continue
        key = d["device_id"] or d["hostname"].lower()
        if key not in by_id or d["last_event"] > by_id[key]["last_event"]:
            by_id[key] = d
    merged: dict[tuple, dict] = {}
    for d in by_id.values():
        key = (d["user"].lower(), d["hostname"].lower()) if d["user"] and d["hostname"] else ("", d["device_id"])
        if key not in merged or d["last_event"] > merged[key]["last_event"]:
            merged[key] = d
    return list(merged.values())


def hosts_with_events(client, start: int, end: int) -> set[str]:
    """Hostnames (lower case) with any client status event (heartbeat, tunnel...) in [start, end)."""
    if end <= start:
        return set()
    rows = grouped(datasearch(client, "clientstatusevent", "client event history",
                              {"starttime": start, "endtime": end, "groupbys": "hostname", "fields": "hostname,n:count(id)"}))
    return {str(r.get("hostname") or "").strip().lower() for r in rows if r.get("hostname")}


def hosts_with_npa(client, start: int, end: int) -> set[str]:
    """Hostnames (lower case) with any network event (NPA connection) in [start, end); 30-day retention."""
    if end <= start:
        return set()
    rows = grouped(datasearch(client, "network", "NPA network events",
                              {"starttime": start, "endtime": end, "groupbys": "hostname", "fields": "hostname,n:count(id)"}))
    return {str(r.get("hostname") or "").strip().lower() for r in rows if r.get("hostname")}


def last_client_event(client, hostname: str, start: int, end: int) -> int:
    """Newest client status event (heartbeat, tunnel up/down...) for a hostname in [start, end)."""
    q = quote(hostname)
    if not q or end <= start:
        return 0
    rows = datasearch(client, "clientstatusevent", "client event history",
                      {"starttime": start, "endtime": end, "query": f"hostname eq {q}", "fields": "timestamp,hostname"},
                      page=1000, max_pages=3)
    return max((_int(r.get("timestamp")) for r in rows), default=0)


def last_npa_activity(client, hostname: str, start: int, end: int) -> int:
    """Newest network event for a hostname in [start, end), at the session's end time."""
    q = quote(hostname)
    if not q or end <= start:
        return 0
    rows = datasearch(client, "network", "NPA network events",
                      {"starttime": start, "endtime": end, "query": f"hostname eq {q}", "fields": "timestamp,end_time"},
                      page=1000, max_pages=3)
    return max((max(_int(r.get("end_time")), _int(r.get("timestamp"))) for r in rows), default=0)


# ---- one day of NPA activity (daily job) ------------------------------------------
def day_aggregates(client, start: int, end: int) -> dict:
    base = {"starttime": start, "endtime": end}
    hits = None
    for gb in ("policy,app,access_method", "policy,app"):
        try:
            rows = grouped(datasearch(client, "network", "NPA policy hits",
                                      dict(base, groupbys=gb, fields=gb + ",hits:count(id),sessions:sum(num_sessions)")))
            hits = [{"policy": str(r.get("policy") or ""), "app": str(r.get("app") or ""),
                     "access_method": str(r.get("access_method") or ""),
                     "hits": _int(r.get("hits")), "sessions": _int(r.get("sessions"))} for r in rows]
            break
        except ReportApiError as e:
            if e.kind not in ("query_failed", "error"):
                raise
    if hits is None:
        raise ReportApiError("Netskope rejected the policy hits query.", "query_failed")
    users = grouped(datasearch(client, "network", "NPA users per policy",
                               dict(base, groupbys="policy,user", fields="policy,user,hits:count(id)")))
    devs = grouped(datasearch(client, "network", "device activity",
                              dict(base, groupbys="user,hostname", fields="user,hostname,hits:count(id)")))
    return {
        "hits": [h for h in hits if h["policy"]],
        "policy_users": [{"policy": str(u.get("policy") or ""), "user": str(u.get("user") or ""),
                          "hits": _int(u.get("hits"))} for u in users if u.get("policy") and u.get("user")],
        "devices": [{"user": str(d.get("user") or ""), "hostname": str(d.get("hostname") or ""),
                     "hits": _int(d.get("hits"))} for d in devs if d.get("hostname")],
    }


# ---- permission check for the stored token -------------------------------------
def check_permissions(client, now: int) -> list[dict]:
    checks = (
        ("NPA policy rules", "GET", "/api/v2/policy/npa/rules", {"params": {"limit": 1}}),
        ("Private apps", "GET", "/api/v2/steering/apps/private", {"params": {"limit": 1}}),
        ("Device classification", "GET", "/api/v2/deviceclassification/tags", {"params": {"limit": 1}}),
        ("Device status", "GET", DS + "clientstatus", {"params": {"endtime": now, "limit": 1, "fields": "device_id"}}),
        ("Client event history", "GET", DS + "clientstatusevent",
         {"params": {"starttime": now - 3600, "endtime": now, "limit": 1, "fields": "timestamp"}}),
        ("Network events (NPA hits)", "GET", DS + "network",
         {"params": {"starttime": now - 3600, "endtime": now, "limit": 1, "fields": "timestamp"}}),
        ("Users (licence coverage)", "POST", "/api/v2/users/getusers",
         {"json": {"query": {"paging": {"page": 1, "pageSize": 1}, "filter": {"accounts.deleted": False},
                             "projection": ["id"]}}}),
    )
    out = []
    for label, method, path, kw in checks:
        try:
            call(client, method, path, label, **kw)
            out.append({"label": label, "ok": True, "detail": ""})
        except ReportApiError as e:
            out.append({"label": label, "ok": False, "detail": e.message, "kind": e.kind})
    return out
