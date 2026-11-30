"""Builds the report context (used by the web preview and the Word file) and
renders the Word template with docxtpl. The template is customer material and is
not in the repository: its path is AS4PUR_REPORT_TEMPLATE_PATH (see profile.py)."""
from __future__ import annotations

import json
import os
import time

from . import analysis, timeutil

TEMPLATE = ""   # set from settings.report_template_path by service.reporter()


def template_ok() -> bool:
    return bool(TEMPLATE) and os.path.isfile(TEMPLATE)

# Screenshot slots: key -> (label in the page, section)
SLOTS = {
    "logo_customer": ("Logo pelanggan (cover)", "Cover"),
    "logo_provider": ("Logo penyusun (cover)", "Cover"),
    "cap_overview": ("Dashboard user / device overview", "Lampiran 8.1 (1.3)"),
    "cap_dev15": ("Daftar devices last event 15–30 hari", "Lampiran 8.2 (2.1)"),
    "cap_dev30": ("Daftar devices last event > 30 hari", "Lampiran 8.3 (2.2)"),
    "cap_rtp_strict": ("Konfigurasi RTP NPA policy 3.1 (COD dan BYOD)", "Lampiran 8.4 (3.1)"),
    "cap_rtp_other": ("Konfigurasi RTP NPA policy lainnya (3.2)", "Lampiran 8.5 (3.2)"),
    "cap_class": ("Device classification yang applied to policy", "Lampiran 8.6 (3.3)"),
    "cap_default": ("RTP default action policy = deny", "Lampiran 8.7 (4.2)"),
}
FALLBACK: dict[str, str] = {}
NO_CAPTURE = "(Capture belum diunggah)"

TEXT_INPUTS = (
    # key, label, default
    ("version", "Versi dokumen", "1.0"),
    ("report_date", "Tanggal laporan (dd-mm-yyyy)", ""),
    ("prepared_by", "Disusun oleh (nama engineer)", ""),
    ("prepared_title", "Jabatan penyusun", ""),
    ("reviewed_by", "Diperiksa / disetujui oleh (nama PIC pelanggan)", ""),
    ("reviewed_title", "Jabatan PIC pelanggan", ""),
    ("approved_date", "Tanggal persetujuan (dd-mm-yyyy)", ""),
    ("strict_policies", "3.1 Policy wajib COD dan BYOD (pisahkan dengan koma; policy lain masuk 3.2)", ""),
    ("lic_total", "1.2 Total lisensi NPA yang dimiliki", ""),
    ("lic_users", "1.2 Total user terdaftar (kosong = dari API)", ""),
    ("lic_devices", "1.2 Perangkat yang menggunakan Netskope Client (kosong = dari API)", ""),
    ("lic_captured", "1.2 Data diambil pada (dd-mm-yyyy hh:mm WIB)", ""),
    ("util_analysis", "1.3 Analisis (kosong = teks otomatis)", ""),
    ("class_review", "3.3 Hasil review (kosong = teks otomatis)", ""),
    ("dp_name", "4.2 Nama default policy", ""),
    ("dp_position", "4.2 Posisi", "Paling bawah"),
    ("dp_action", "4.2 Action", "Deny / Block"),
    ("dp_status", "4.2 Status", "Enabled"),
    ("dp_sesuai", "4.2 Sesuai? (Ya/Tidak)", ""),
)
LONG_INPUTS = {"util_analysis", "class_review", "strict_policies"}
# Typed values that are carried over to next month as defaults
CARRY = {"strict_policies", "version", "prepared_by", "prepared_title", "reviewed_by", "reviewed_title", "lic_total",
         "dp_name", "dp_position", "dp_action", "dp_status", "dp_sesuai"}


def num(n) -> str:
    if n is None or n == "":
        return "-"
    try:
        return f"{int(n):,}".replace(",", ".")
    except (TypeError, ValueError):
        return str(n)


def pct(v) -> str:
    return f"{v:.1f}".replace(".", ",") if isinstance(v, (int, float)) else str(v)


def inputs_with_defaults(month: str, saved: dict, previous: dict, off: int) -> dict:
    vals = {}
    for key, _label, default in TEXT_INPUTS:
        if key in saved:
            vals[key] = saved[key]
        elif key in CARRY and previous.get(key):
            vals[key] = previous[key]
        elif key == "strict_policies":
            vals[key] = ", ".join(analysis.STRICT_POLICIES)   # from the report profile
        else:
            vals[key] = default
    if not vals.get("report_date"):
        vals["report_date"] = timeutil.fmt_dt(int(time.time()), off, with_time=False)
    # 2.1 / 2.2 hide uninstalled devices: on by default, the choice carries over to next month
    vals["exclude_uninstalled"] = saved.get("exclude_uninstalled", previous.get("exclude_uninstalled", "1"))
    return vals


def recommendations(data: dict, saved: dict, hide_uninstalled: bool = False) -> list[dict]:
    """Saved (hand-edited) rows win; otherwise redrafted from the data on every view / generate."""
    raw = saved.get("recs_json")
    if raw:
        try:
            recs = json.loads(raw)
            if isinstance(recs, list):
                return [r for r in recs if isinstance(r, dict)]
        except ValueError:
            pass
    if hide_uninstalled:  # same device lists as 2.1 / 2.2
        data = dict(data)
        for k in ("devices_15_30", "devices_30"):
            data[k] = [d for d in data.get(k) or [] if not d.get("uninstalled")]
    return analysis.draft_recommendations(data)


def _rows(items: list[dict], empty: dict) -> list[dict]:
    if not items:
        return [dict(empty, no="-")]
    return [dict(r, no=i) for i, r in enumerate(items, 1)]


def build_context(data: dict, vals: dict, recs: list[dict], changes: list[dict], off: int) -> dict:
    """Everything the template shows, as plain text (images are added by render())."""
    month = data["month"]
    start, end = data["start"], data["end"]
    period = f"{timeutil.fmt_dt(start, off, False)} s.d. {timeutil.fmt_dt(end - 1, off, False)}"
    hide_uninstalled = vals.get("exclude_uninstalled") == "1"
    u = _utilization(data, hide_uninstalled)
    prev = (data.get("prev_utilization_installed") if hide_uninstalled else data.get("prev_utilization")) or None

    lic_total = _to_int(vals.get("lic_total"))
    lic_users = _to_int(vals.get("lic_users")) if vals.get("lic_users") else data.get("users_provisioned")
    cu = data.get("client_usage")      # missing in data collected before 13 Nov 2026: collect again
    lic_devices = _to_int(vals.get("lic_devices")) if vals.get("lic_devices") else (cu or {}).get("devices")
    remaining = (lic_total - lic_users) if (lic_total is not None and lic_users is not None) else None
    lic_pct = round(100.0 * lic_users / lic_total, 1) if (lic_total and lic_users is not None) else None

    analysis_text = vals.get("util_analysis") or _auto_util_text(u, prev)
    bad = [r for r in data["rules_strict"] + data["rules_other"] if r.get("sesuai") == "Tidak"]
    class_review = vals.get("class_review") or (
        "Seluruh policy sudah sesuai ketentuan." if not bad else
        f"Ditemukan {len(bad)} policy yang belum sesuai ketentuan, lihat Bagian 6.")

    hits_by_name = {h["name"]: h for h in data.get("hits") or []}

    def rule_row(r):
        h = hits_by_name.get(r["name"], {})
        sessions = h.get("sessions") or 0
        return {"name": r["name"], "apps": ", ".join(r["apps"]) or "-", "classification": r["classification"],
                "action": r["action"], "status": r["status"], "sesuai": r["sesuai"], "reason": r.get("reason", ""),
                "access": r["access"], "sessions": num(sessions), "usage": "Used" if sessions else "Unused",
                "users": h.get("users", 0)}

    def class_row(c):
        name = c["name"] if c["posture"] != "-" else f"{c['name']} (postur tidak dikenali)"
        return {"name": name, "os": c["os"], "criteria": c["criteria"], "policies": c["policies"],
                "status": _change_status(c.get("modified"), c.get("modified_by"), start, end, off)}

    no_class = {"name": "Tidak ada", "os": "", "criteria": "", "policies": "", "status": ""}
    all_rules = data["rules_strict"] + data["rules_other"]
    other_client = [r for r in data["rules_other"] if not r.get("clientless_only")]
    other_clientless = [r for r in data["rules_other"] if r.get("clientless_only")]
    no_rule = {"name": "Tidak ada policy", "apps": "", "classification": "", "action": "", "status": "", "sesuai": "",
               "sessions": "", "usage": ""}

    def dev_list(rows):
        return [r for r in rows if not (hide_uninstalled and r.get("uninstalled"))]

    def dev_rows(rows):
        return _rows(dev_list(rows), {"user": "Tidak ada perangkat", "hostname": "", "os": "", "classification": "",
                                      "last_seen_text": ""})

    def dev_count(rows):
        shown = len(dev_list(rows))
        hidden = len(rows) - shown
        return num(shown) + (f" ({num(hidden)} perangkat berstatus uninstalled tidak ditampilkan)" if hidden else "")

    hits = [{"name": h["name"], "apps": h["apps"], "classification": h["classification"], "action": h["action"],
             "events": num(h.get("events", 0)), "sessions": num(h["sessions"]), "note": _hits_note(h), "users": h["users"], "access": h["access"],
             "per_app": h.get("per_app", []), "enabled": h["enabled"]} for h in data["hits"]]
    cov, tot = data.get("hits_days_covered", 0), data.get("hits_days_total", 0)
    hits_range = _days_text(data.get("hits_days") or [], off) or period
    coverage = "" if cov >= tot else (f" Catatan: data tersedia untuk {cov} dari {tot} hari periode laporan; "
                                     "hari lainnya sudah melewati retensi Netskope (30 hari) sebelum "
                                     "pengumpulan harian berjalan.")
    findings = sum(1 for p in data.get("ports") or [] if p.get("finding"))
    ports_summary = ("Pada periode ini tidak ditemukan aplikasi yang menggunakan port sensitif yang melanggar ketentuan."
                     if not findings else
                     f"Ditemukan {findings} aplikasi dengan port sensitif yang perlu ditindaklanjuti (kolom Warning), "
                     "lihat Bagian 6.")
    return {
        "month": month, "month_label": timeutil.month_label(month), "period": period,
        "report_date": vals.get("report_date", ""), "version": vals.get("version", ""),
        "prepared_by": vals.get("prepared_by") or "-", "prepared_title": vals.get("prepared_title") or "-",
        "reviewed_by": vals.get("reviewed_by") or "-", "reviewed_title": vals.get("reviewed_title") or "-",
        "approved_date": vals.get("approved_date") or "-",
        "usage": _usage(cu, lic_devices),
        "usage_rows": _rows([dict(r, status_text=r["status"] if r["counted"] else
                                  ("Removed" if "remov" in f"{r['status']} {r['event']}".lower() else "Uninstalled")
                                  + " (tidak dihitung)",
                                  event_text=f"{r['event']}, {r['last_event_text']}")
                             for r in data.get("client_devices") or []],
                            {"user": "Belum tersedia, lakukan Collect ulang", "hostname": "", "os": "",
                             "status_text": "", "event_text": ""}),
        "lic": {"total": num(lic_total), "users": num(lic_users), "devices": num(lic_devices),
                "in_users": num((cu or {}).get("users")),
                "remaining": num(remaining), "pct": pct(lic_pct) if lic_pct is not None else "-",
                "captured": vals.get("lic_captured") or data["ref_text"]},
        "util": {k: (num(u[k]) if not k.endswith("_pct") else pct(u[k]))
                 for k in ("total", "active", "d15_30", "d30", "active_pct", "d15_30_pct", "d30_pct")},
        "util_analysis": analysis_text,
        "ref_text": data["ref_text"],
        "cutoff14": timeutil.fmt_dt(data["cutoff_14"], off, False),
        "cutoff30": timeutil.fmt_dt(data["cutoff_30"], off, False),
        "n15": dev_count(data["devices_15_30"]), "n30": dev_count(data["devices_30"]),
        # 2.1 / 2.2 summaries: the same device total as 1.3, split at 14 and at 30 days
        "dev_sum15": {"active": num(u["active"]), "inactive": num(u["d15_30"] + u["d30"]), "total": num(u["total"])},
        "dev_sum30": {"active": num(u["active"] + u["d15_30"]), "inactive": num(u["d30"]), "total": num(u["total"])},
        "hide_uninstalled": hide_uninstalled,
        "dev15": dev_rows(data["devices_15_30"]), "dev30": dev_rows(data["devices_30"]),
        "rules_strict": _rows([rule_row(r) for r in data["rules_strict"]], no_rule),
        "rules_client": _rows([rule_row(r) for r in other_client], no_rule),
        "rules_clientless": _rows([rule_row(r) for r in other_clientless], no_rule),
        "summary": _summary([rule_row(r) | {"clientless_only": r.get("clientless_only")} for r in all_rules]),
        "classes_byod": _rows([class_row(c) for c in data["classifications"] if c["posture"] == "BYOD"], no_class),
        # a classification without a COD / BYOD suffix is listed with COD and says so in its name
        "classes_cod": _rows([class_row(c) for c in data["classifications"] if c["posture"] != "BYOD"], no_class),
        "class_review": class_review,
        "hits": _rows(hits, {"name": "Tidak ada policy", "apps": "", "classification": "", "action": "",
                             "events": "", "sessions": "", "note": ""}),
        "hits_coverage": coverage, "hits_range": hits_range,
        "ports": _rows(data["ports"], {"app": "Tidak ada private app", "host": "", "ports": "", "protocol": "",
                                       "warning": "", "database": ""}),
        "ports_summary": ports_summary, "port_findings": findings,
        "port_count": {"sesuai": num(len(data["ports"]) - findings), "tidak": num(findings),
                       "total": num(len(data["ports"]))},
        "dp": {k: vals.get("dp_" + k) or "-" for k in ("name", "position", "action", "status", "sesuai")},
        "changes": _rows([{"date": timeutil.fmt_dt(_day_ts(c["day"], off), off, False), "activity": c["activity"],
                           "description": c["description"], "requestor": c["requestor"],
                           "before_asset": c["before_asset"], "after_asset": c["after_asset"], "id": c["id"]}
                          for c in changes],
                         {"date": "", "activity": "Tidak ada perubahan", "description": "", "requestor": "",
                          "before_asset": "", "after_asset": ""}),
        "changes_total": num(len(changes)),
        "recs": _rows(recs, {"activity": "Tidak ada rekomendasi", "description": "", "ref": ""}),
    }


def _summary(rows: list[dict]) -> dict:
    """Chapter 3 summary per access type: conformity and used / unused (by session hits)."""
    out = {}
    for key, pick in (("client", lambda r: not r["clientless_only"]), ("clientless", lambda r: r["clientless_only"]),
                      ("total", lambda r: True)):
        rs = [r for r in rows if pick(r)]
        ya = sum(1 for r in rs if r["sesuai"] == "Ya")
        tidak = sum(1 for r in rs if r["sesuai"] == "Tidak")
        na = len(rs) - ya - tidak
        parts = [f"{num(ya)} sesuai"] if ya or tidak else []
        if tidak:
            parts.append(f"{num(tidak)} tidak sesuai")
        if na:
            parts.append(f"{num(na)} tidak berlaku")
        used = sum(1 for r in rs if r["usage"] == "Used")
        out[key] = {"n": num(len(rs)), "sesuai": ", ".join(parts) or "-",
                    "usage": f"{num(used)} used, {num(len(rs) - used)} unused" if rs else "-",
                    "ya": ya, "tidak": tidak, "used": used, "unused": len(rs) - used}
    return out


def _change_status(modified: str, by: str, start: int, end: int, off: int) -> str:
    """3.3 Status Changes: when the classification was last updated, and whether that was in this period."""
    ts = _iso_ts(modified)
    if not ts:
        return "-"
    who = (by or "").split("@")[0]
    text = f"Last update {timeutil.fmt_dt(ts, off)} {timeutil.tz_label(off)}" + (f" oleh {who}" if who else "")
    if start <= ts < end:
        return text + " (diubah pada periode ini)"
    return text + (" (tidak ada perubahan pada periode ini)" if ts < start else "")


def _iso_ts(value) -> int:
    from datetime import datetime

    v = str(value or "").strip()
    if not v:
        return 0
    try:
        return int(datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return 0


def _usage(cu: dict | None, devices) -> dict:
    """1.2 detail table under the licence table: counted vs left out (Uninstalled / Removed)."""
    if not cu:
        dash = "-"
        return {"devices": dash, "users": dash, "gone_devices": dash, "gone_users": dash,
                "total_devices": dash, "total_users": dash,
                "note": "Rincian belum tersedia untuk data ini; lakukan Collect ulang untuk menghitungnya."}
    n_dev = devices if devices is not None else cu["devices"]
    parts = ["Perangkat dihitung dari status Netskope Client per tanggal pengambilan data; perangkat berstatus "
             "Uninstalled atau Removed tidak dihitung sebagai pengguna Netskope."]
    if n_dev > cu["users"]:
        parts.append(f"Jumlah perangkat ({num(n_dev)}) lebih banyak dari jumlah user ({num(cu['users'])}) "
                     "karena satu user dapat menggunakan lebih dari satu perangkat.")
    if cu["gone_devices"]:
        still = cu["gone_users_still_using"]
        parts.append(f"Terdapat {num(cu['gone_devices'])} perangkat Uninstalled / Removed milik {num(cu['gone_users'])} user"
                     + (f"; {num(still)} user di antaranya masih menggunakan perangkat lain yang terpasang, sehingga "
                        f"total user unik adalah {num(cu['total_users'])}." if still else "."))
    return {"devices": num(n_dev), "users": num(cu["users"]),
            "gone_devices": num(cu["gone_devices"]), "gone_users": num(cu["gone_users"]),
            "total_devices": num(cu["total_devices"]), "total_users": num(cu["total_users"]),
            "note": " ".join(parts)}


def _utilization(data: dict, hide_uninstalled: bool) -> dict:
    """1.3 counts, with or without uninstalled devices (same filter as 2.1 / 2.2)."""
    if not hide_uninstalled:
        return data["utilization"]
    if data.get("utilization_installed"):
        return data["utilization_installed"]
    # data collected before this field existed: uninstalled devices are only in the inactive lists
    u = dict(data["utilization"])
    for key, rows in (("d15_30", data.get("devices_15_30") or []), ("d30", data.get("devices_30") or [])):
        n = sum(1 for r in rows if r.get("uninstalled"))
        u[key] -= n
        u["total"] -= n
    for k in ("active", "d15_30", "d30"):
        u[k + "_pct"] = round(100.0 * u[k] / u["total"], 1) if u["total"] else 0.0
    return u


def _hits_note(h: dict) -> str:
    if not h.get("enabled", True):
        return "Policy disabled"
    if not h.get("sessions"):
        return "0 hits, kandidat review"
    return f"{num(h.get('users', 0))} user unik"


def _days_text(days: list[str], off: int) -> str:
    """'12-10-2026 s.d. 31-10-2026' when contiguous, else first..last with the day count."""
    if not days:
        return ""
    days = sorted(days)
    first = timeutil.fmt_dt(timeutil.day_bounds(days[0], off)[0], off, False)
    last = timeutil.fmt_dt(timeutil.day_bounds(days[-1], off)[0], off, False)
    span = (timeutil.day_bounds(days[-1], off)[0] - timeutil.day_bounds(days[0], off)[0]) // 86400 + 1
    text = f"{first} s.d. {last}"
    return text if span == len(days) else f"{text} ({len(days)} hari dengan data)"


def _to_int(v):
    try:
        return int(str(v).replace(".", "").replace(",", "").strip())
    except (TypeError, ValueError):
        return None


def _day_ts(day: str, off: int) -> int:
    try:
        return timeutil.day_bounds(day, off)[0]
    except ValueError:
        return 0


def _auto_util_text(u: dict, prev: dict | None) -> str:
    text = f"Tingkat utilitas perangkat aktif periode ini sebesar {pct(u['active_pct'])} % ({num(u['active'])} dari {num(u['total'])} perangkat)"
    if prev and isinstance(prev, dict) and prev.get("total"):
        diff = round(u["active_pct"] - prev.get("active_pct", 0), 1)
        word = "naik" if diff > 0 else ("turun" if diff < 0 else "sama")
        text += f", {word} {pct(abs(diff))} % dibanding periode sebelumnya" if diff else ", sama dengan periode sebelumnya"
    return text + "."


def image_ok(data: bytes) -> bool:
    """True if Word's image reader can parse it (the same check python-docx does when rendering)."""
    from docx.image.image import Image

    try:
        Image.from_blob(data)
        return True
    except Exception:
        return False


def render(ctx: dict, slot_path, asset_path, out_path: str) -> str:
    """slot_path(slot) -> image file or None; asset_path(asset_id) -> image file or None."""
    from docx.shared import Mm
    from docxtpl import DocxTemplate, InlineImage

    tpl = DocxTemplate(TEMPLATE)

    def image(path, width_mm):
        if not path or not os.path.isfile(path):
            return None
        with open(path, "rb") as f:
            if not image_ok(f.read()):
                return None   # a damaged file must not break the whole report
        return InlineImage(tpl, path, width=Mm(width_mm))

    c = dict(ctx)
    for slot in SLOTS:
        path = slot_path(slot) or (slot_path(FALLBACK[slot]) if slot in FALLBACK else None)
        width = 35 if slot.startswith("logo_") else 150
        img = image(path, width)
        c[slot] = img if img is not None else ("" if slot.startswith("logo_") else NO_CAPTURE)
    rows = []
    for r in ctx["changes"]:
        r = dict(r)
        r["before"] = image(asset_path(r.get("before_asset")), 55) or "-"   # shown in Lampiran 8.8
        r["after"] = image(asset_path(r.get("after_asset")), 55) or "-"
        rows.append(r)
    c["changes"] = rows
    tpl.render(c, autoescape=True)
    tpl.save(out_path)
    return out_path
