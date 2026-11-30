"""Background work: the daily NPA collection and the month collection.

Daily job: NPA network events are kept only 30 days, so every day the previous
day's per-policy hits/sessions, users per policy and per-device activity are
saved (backfilling up to 28 days after downtime).

Month collection (started from the page): configuration snapshot (rules,
classifications, private apps), hits from the daily store, and devices as of the
reference date, each inactive candidate confirmed against client event history
and NPA activity before it is listed.
"""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from . import analysis, api, audit, crypto, timeutil
from .api import ReportApiError

log = logging.getLogger("as4pur.reporting")

NPA_RETENTION_DAYS = 29          # keep a day of margin under Netskope's 30
BACKFILL_DAYS = 28
CHECK_EVERY_SEC = 15 * 60
EVIDENCE_WORKERS = 2               # Netskope rate-limits datasearch; keep concurrency low


class NotConfigured(RuntimeError):
    pass


class Reporter:
    def __init__(self, cfg, store):
        self.cfg = cfg
        self.store = store
        self.off = cfg.REPORT_UTC_OFFSET_H
        self._day_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---- stored connection -----------------------------------------------------
    def settings(self) -> dict:
        return self.store.get_settings()

    def configured(self) -> bool:
        s = self.settings()
        return bool(crypto.key_ok(self.cfg.REPORT_KEY) and s.get("tenant") and s.get("token_enc"))

    def client(self):
        s = self.settings()
        if not (s.get("tenant") and s.get("token_enc")):
            raise NotConfigured("No tenant/token saved yet. Open Settings.")
        token = crypto.decrypt(self.cfg.REPORT_KEY, s["token_enc"])
        return self.cfg.client_factory(s["tenant"], token)

    def _note_api(self, ok: bool, error: str = "") -> None:
        if ok:
            self.store.set_settings(last_ok=int(time.time()), last_error="")
        else:
            self.store.set_settings(last_error=error[:300], last_error_at=int(time.time()))

    # ---- daily collection ------------------------------------------------------
    def collect_day(self, day: str, client=None, require_data: bool = False) -> int:
        """require_data: for days that may be past Netskope's retention, an empty answer
        means "no data kept", not "no traffic", so the day is not marked collected."""
        own = client is None
        client = client or self.client()
        try:
            start, end = timeutil.day_bounds(day, self.off)
            agg = api.day_aggregates(client, start, end)
            if require_data and not (agg["hits"] or agg["policy_users"] or agg["devices"]):
                raise ReportApiError("No data for this day (past Netskope's 30-day retention).", "no_data")
            rows = self.store.save_day(day, agg["hits"], agg["policy_users"], agg["devices"])
            self._note_api(True)
            return rows
        except ReportApiError as e:
            self.store.mark_day_failed(day, e.message)
            if e.kind != "no_data":
                self._note_api(False, e.message)
            raise
        finally:
            if own:
                client.close()

    def pending_days(self, now: float | None = None) -> list[str]:
        today = timeutil.local_today(self.off, now)
        days = [(today - timedelta(days=i)).isoformat() for i in range(BACKFILL_DAYS, 0, -1)]
        done = self.store.collected_days(days)
        return [d for d in days if done.get(d, {}).get("status") != "ok"]

    def run_daily(self, now: float | None = None) -> dict:
        """Collect every complete day of the last 28 that is not stored yet."""
        if not self.configured():
            return {"collected": 0, "failed": 0, "skipped": "not configured"}
        if not self._day_lock.acquire(blocking=False):
            return {"collected": 0, "failed": 0, "skipped": "already running"}
        n_ok = n_fail = 0
        try:
            client = self.client()
            try:
                for day in self.pending_days(now):
                    try:
                        self.collect_day(day, client)
                        n_ok += 1
                    except ReportApiError as e:
                        n_fail += 1
                        if e.kind in ("invalid_token", "denied", "unreachable"):
                            break  # same answer for every day; try again next round
            finally:
                client.close()
        except (NotConfigured, crypto.KeyError_) as e:
            self._note_api(False, str(e))
        finally:
            self._day_lock.release()
        if n_ok or n_fail:
            audit.log("report_daily_collect", collected=n_ok, failed=n_fail)
        return {"collected": n_ok, "failed": n_fail}

    def start_scheduler(self) -> None:
        if self._thread and self._thread.is_alive():
            return

        def loop():
            if self._stop.wait(60):     # let the app finish starting
                return
            while True:
                try:
                    self.run_daily()
                except Exception:       # never let the scheduler die
                    log.exception("daily report collection failed")
                if self._stop.wait(CHECK_EVERY_SEC):
                    return

        self._thread = threading.Thread(target=loop, name="report-daily", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    # ---- month collection --------------------------------------------------------
    def reference(self, month: str, option: str, now: float | None = None) -> int:
        _, month_end = timeutil.month_bounds(month, self.off)
        now = int(now if now is not None else time.time())
        return month_end if option == "A" else now

    def start_month(self, month: str, user: str, option: str) -> bool:
        if not self.store.start_report(month, user, option):
            return False
        t = threading.Thread(target=self._month_thread, args=(month, user, option), name=f"report-{month}", daemon=True)
        t.start()
        return True

    def _month_thread(self, month: str, user: str, option: str) -> None:
        try:
            data, ref = self.collect_month(month, option, progress=lambda m: self.store.report_progress(month, m))
            self.store.finish_report(month, data, ref)
            audit.log("report_collected", user=user, month=month, option=option,
                      rules=len(data["rules_strict"]) + len(data["rules_other"]),
                      devices=data["utilization"]["total"])
        except (ReportApiError, NotConfigured, crypto.KeyError_) as e:
            msg = getattr(e, "message", None) or str(e)
            self.store.fail_report(month, msg)
            audit.log("report_collect_failed", user=user, month=month, reason=msg)
        except Exception as e:  # keep the page usable, log the detail
            log.exception("month collection crashed")
            self.store.fail_report(month, f"Unexpected error: {type(e).__name__}")
            audit.log("report_collect_failed", user=user, month=month, reason=type(e).__name__)

    def collect_month(self, month: str, option: str, progress=lambda m: None, now: float | None = None):
        now = int(now if now is not None else time.time())
        start, end = timeutil.month_bounds(month, self.off)
        ref = self.reference(month, option, now)
        client = self.client()
        try:
            # 1. NPA rules and device classifications
            progress("Reading NPA rules and device classifications")
            raw_rules = [r for r in api.npa_rules(client) if analysis.is_npa_rule(r.get("rule_name"))]
            tags = api.class_tags(client)
            tag_names = {str(t.get("id")): str(t.get("name") or "") for t in tags}
            rules = [analysis.rule_view(r, tag_names) for r in raw_rules]
            rules.sort(key=lambda r: r["name"].lower())
            used_names = sorted({tag_names.get(i, "") for r in rules for i in r["class_ids"]} - {""})
            checks = {n: api.class_rules(client, n) for n in used_names}
            class_rows = analysis.classification_rows(tags, checks, rules)

            sec3 = {"strict": [], "other": []}
            for r in rules:
                row = dict(r, **analysis.posture_check(r))
                row["status"] = "Enabled" if r["enabled"] else "Disabled"
                sec3[row["group"]].append(row)

            # 2. Private apps and sensitive ports
            progress("Reading private apps")
            apps = api.private_apps(client)
            ports = sorted((analysis.port_check(a) for a in apps), key=lambda p: (not p["finding"], p["app"].lower()))

            # 3. Policy hits from the daily store (collect missing days still inside retention)
            progress("Collecting NPA hits")
            days = timeutil.days_of_month(month)
            today = timeutil.local_today(self.off, now)
            oldest_live = (today - timedelta(days=NPA_RETENTION_DAYS)).isoformat()
            with self._day_lock:     # never in parallel with the daily job (rate limits)
                have = self.store.collected_days(days)
                for d in days:
                    if have.get(d, {}).get("status") == "ok" or d >= today.isoformat():
                        continue
                    try:
                        self.collect_day(d, client, require_data=d < oldest_live)
                    except ReportApiError as e:
                        if e.kind in ("invalid_token", "denied", "unreachable"):
                            raise
            have = self.store.collected_days(days)
            covered = [d for d in days if have.get(d, {}).get("status") == "ok"]
            agg: dict[str, dict] = {}
            for h in self.store.month_hits(covered) if covered else []:
                a = agg.setdefault(h["policy"].lower(), {"sessions": 0, "events": 0, "apps": {}, "methods": set()})
                a["sessions"] += h["sessions"]
                a["events"] += h["hits"]
                a["apps"][h["app"]] = a["apps"].get(h["app"], 0) + h["sessions"]
                if h["access_method"]:
                    a["methods"].add(h["access_method"])
            users = {k.lower(): v for k, v in (self.store.month_policy_users(covered) if covered else {}).items()}
            hits = []
            for r in rules:
                a = agg.get(r["name"].lower(), {"sessions": 0, "events": 0, "apps": {}, "methods": set()})
                n_users = users.get(r["name"].lower(), 0)
                if not r["enabled"]:
                    note = "Policy disabled"
                elif not a["sessions"]:
                    note = "0 hits, kandidat review"
                else:
                    note = f"{n_users} user"
                hits.append({
                    "name": r["name"], "apps": ", ".join(r["apps"]) or "-",
                    "classification": ", ".join(r["postures"]) or ("Tidak berlaku" if r["clientless_only"] else "-"),
                    "action": r["action"], "access": r["access"], "enabled": r["enabled"],
                    "sessions": a["sessions"], "events": a["events"], "users": n_users, "note": note,
                    "per_app": sorted(({"app": k, "sessions": v} for k, v in a["apps"].items()),
                                      key=lambda x: -x["sessions"]),
                    "event_methods": ", ".join(sorted("Clientless" if m == "Browser Access" else m for m in a["methods"])),
                })

            # 4. Devices as of the reference date.
            # Client status holds ONE current record per device (tested on a production tenant, 10 Nov 2026:
            # endtime=1 Nov dropped the 331 devices updated after it). So: take today's device list,
            # drop devices installed after the reference date, and decide activity at the
            # reference date from client event history + NPA activity in the 14 / 30-day windows.
            progress("Reading devices")
            devs = [d for d in api.devices(client, now)
                    if not (d.get("installed") and d["installed"] >= ref)]
            day_s = 86400
            w14, w30 = (ref - 14 * day_s, ref), (ref - 30 * day_s, ref)
            live_from = now - NPA_RETENTION_DAYS * day_s

            def window_hosts(start_ts: int, end_ts: int) -> set[str]:
                hosts = api.hosts_with_events(client, start_ts, end_ts)
                if end_ts > live_from:
                    hosts |= api.hosts_with_npa(client, max(start_ts, live_from), end_ts)
                first = timeutil.local_today(self.off, start_ts)
                last = timeutil.local_today(self.off, end_ts - 1)
                days_in = [(first + timedelta(days=i)).isoformat() for i in range((last - first).days + 1)]
                hosts |= set(self.store.device_activity(days_in))   # saved by the daily job (older than 30 days)
                return hosts

            progress("Reading client event history and NPA activity")
            active14 = window_hosts(*w14)
            active30 = active14 | window_hosts(w30[0], w14[0])

            for d in devs:
                host = d["hostname"].lower()
                last = d["last_event"] if d["last_event"] <= ref else 0   # client status still valid at ref
                d["last_seen"] = last
                if host in active14 or (last and ref - last <= 14 * day_s):
                    d["bucket"] = "active"
                elif host in active30 or (last and ref - last <= 30 * day_s):
                    d["bucket"] = "d15_30"
                else:
                    d["bucket"] = "d30"
                d["evidence"] = ""

            def pin_time(d):
                """Exact last activity before the reference date, for the printed Last Event Time."""
                host = d["hostname"]
                lo, hi = (w30[0], w14[0]) if d["bucket"] == "d15_30" else (ref - 90 * day_s, w30[0])
                found = ["client status"] if d["last_seen"] else []
                try:
                    ev = api.last_client_event(client, host, lo, hi)
                    if ev > d["last_seen"]:
                        d["last_seen"], found = ev, found + ["client event history"]
                    if hi > live_from:
                        npa = api.last_npa_activity(client, host, max(lo, live_from), hi)
                        if npa > d["last_seen"]:
                            d["last_seen"], found = min(npa, hi - 1), found + ["NPA events"]
                except ReportApiError as e:
                    d["evidence_error"] = e.message
                d["evidence"] = ("last activity from " + ", ".join(found) if found else "no activity found") +                     "; no client event and no NPA connection in the last 14 days before the reference date"

            inactive = [d for d in devs if d["bucket"] != "active"]
            if inactive:
                progress(f"Checking {len(inactive)} inactive devices")
                with ThreadPoolExecutor(max_workers=EVIDENCE_WORKERS) as pool:
                    list(pool.map(pin_time, inactive))

            def dev_row(d):
                return {"user": d["user"] or "-", "hostname": d["hostname"] or "-", "os": d["os"] or "-",
                        "classification": analysis.classification_label(d["class_custom"], d["class_builtin"]),
                        "last_seen": d["last_seen"],
                        "last_seen_text": timeutil.fmt_dt(d["last_seen"], self.off),
                        "days": int((ref - d["last_seen"]) // 86400) if d["last_seen"] else None,
                        "evidence": d["evidence"], "evidence_error": d.get("evidence_error", ""),
                        "uninstalled": bool(d.get("uninstalled")), "last_event_name": d.get("last_event_name", "")}

            d15 = sorted((dev_row(d) for d in devs if d["bucket"] == "d15_30"), key=lambda r: r["last_seen"] or 0)
            d30 = sorted((dev_row(d) for d in devs if d["bucket"] == "d30"), key=lambda r: r["last_seen"] or 0)

            progress("Counting users")
            n_users = api.users_count(client)
            self._note_api(True)
        except ReportApiError as e:
            self._note_api(False, e.message)
            raise
        finally:
            client.close()

        prev = self.store.get_report(timeutil.previous_month(month))
        prev_util = (prev or {}).get("data", {}) or {}
        data = {
            "month": month, "start": start, "end": end, "ref_ts": ref, "ref_option": option,
            "ref_text": f"{timeutil.fmt_dt(ref, self.off)} {timeutil.tz_label(self.off)}",
            "collected_at": now,
            "hits_days_total": len(days), "hits_days_covered": len(covered), "hits_days": covered,
            "rules_strict": sec3["strict"], "rules_other": sec3["other"],
            "classifications": class_rows, "hits": hits, "ports": ports,
            "port_findings": sum(1 for p in ports if p["finding"]),
            "devices_15_30": d15, "devices_30": d30,
            "cutoff_14": ref - 14 * 86400, "cutoff_30": ref - 30 * 86400,
            "utilization": analysis.utilization(devs),
            # 1.2: devices / users on Netskope Client today, Uninstalled and Removed left out
            "client_usage": analysis.client_usage(devs),
            "client_devices": analysis.client_devices(devs, lambda ts: timeutil.fmt_dt(ts, self.off)),
            # same counts without uninstalled devices (the 2.1 / 2.2 filter also applies to 1.3)
            "utilization_installed": analysis.utilization([d for d in devs if not d.get("uninstalled")]),
            "prev_utilization": prev_util.get("utilization"),
            "prev_utilization_installed": prev_util.get("utilization_installed"),
            "users_provisioned": n_users,
            "devices_registered": len(devs),
        }
        data["recommendations"] = analysis.draft_recommendations(data)
        return data, ref
