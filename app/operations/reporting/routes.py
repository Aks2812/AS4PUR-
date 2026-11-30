"""
Monthly Report: collect a month's NPA data from one fixed tenant,
add screenshots, changes and recommendations, preview, and download the Word report.

Unlike every other operation, this one keeps a STORED connection (one read-only
token, encrypted with AS4PUR_REPORT_KEY) because a daily job has to save NPA
events before Netskope's 30-day retention drops them. Only admins can save or
remove that token; every signed-in user can prepare and download reports.
Nothing is ever written to the tenant.
"""
from __future__ import annotations

import json
import os
import re
import time
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response

from ...auth.dependencies import require_login
from ...models import Role, User
from ...security.csrf import get_csrf_token, verify_csrf
from ...templating import templates
from ..netskope_http import NetskopeApiError, base_url
from ..validation import tenant_token_error_message
from . import analysis, api, audit, crypto, docgen, timeutil
from .collector import Reporter
from .service import current_profile, reporter, setup_problem

router = APIRouter(prefix="/operations/reporting")

BASE = "/operations/reporting"
PNG = b"\x89PNG\r\n\x1a\n"
JPEG = b"\xff\xd8\xff"
TEXT_MAX = 4000
DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

# Messages shown after a redirect, by code: nothing typed by a user ever goes into a URL.
MESSAGES = {
    "bad_month": ("warn", "Choose a month as YYYY-MM."),
    "admin_only": ("warn", "Only admins can change the stored connection."),
    "saved_token": ("ok", "Connection saved. The daily collection will use it."),
    "removed_token": ("ok", "Stored token removed. Daily collection is paused."),
    "daily_skipped": ("warn", "Daily collection skipped: it is not configured or already running."),
    "daily_done": ("ok", "Daily collection: {ok} day(s) saved, {fail} failed."),
    "month_open": ("warn", "This month has not ended yet: use the collection date as reference, or wait."),
    "not_configured": ("warn", "Save the tenant and token in Settings first."),
    "collect_started": ("ok", "Collection started. This page refreshes until it is done."),
    "collect_running": ("warn", "A collection for this month is already running."),
    "filter_on": ("ok", "Filter saved: uninstalled devices left out of 1.3, 2.1 and 2.2."),
    "filter_off": ("ok", "Filter saved: uninstalled devices included in 1.3, 2.1 and 2.2."),
    "img_none": ("warn", "Choose an image first."),
    "img_big": ("error", "Image is larger than {mb} MB."),
    "img_type": ("error", "Only PNG or JPEG images are accepted."),
    "img_bad": ("error", "The image file is damaged or could not be read. Save it again as PNG or JPEG."),
    "img_saved": ("ok", "Capture saved."),
    "change_bad": ("warn", "A change needs a date inside this month and an activity name."),
    "recs_saved": ("ok", "Recommendations saved."),
    "recs_reset": ("ok", "Recommendations reset to the draft from the data."),
    "collect_first": ("warn", "Collect the data first."),
    "no_template": ("error", "No Word template on the server: set AS4PUR_REPORT_TEMPLATE_PATH (see README, Monthly Report)."),
}


class ImageError(ValueError):
    pass


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _off(r: Reporter) -> int:
    return r.cfg.REPORT_UTC_OFFSET_H


def _is_admin(user: User) -> bool:
    return user.role == Role.ADMIN


def _go(path: str, msg: str | None = None, anchor: str = "", **nums) -> RedirectResponse:
    q = {"m": msg, **{k: int(v) for k, v in nums.items()}} if msg else {}
    return RedirectResponse(f"{path}{'?' + urlencode(q) if q else ''}{anchor}", status_code=303)


def _message(request: Request, r: Reporter):
    code = request.query_params.get("m", "")
    if code not in MESSAGES:
        return None
    kind, text = MESSAGES[code]
    nums = {"ok": 0, "fail": 0, "mb": r.cfg.REPORT_UPLOAD_MAX_MB}
    for k in ("ok", "fail"):
        v = request.query_params.get(k, "")
        nums[k] = int(v) if v.isdigit() and len(v) < 6 else 0
    if code == "daily_done" and nums["fail"]:
        kind = "warn"
    return {"kind": kind, "text": text.format(**nums)}


def _page(request: Request, r: Reporter, name: str, status_code: int = 200, **ctx):
    off = _off(r)
    return templates.TemplateResponse(
        request, f"operations/reporting/{name}",
        {"csrf_token": get_csrf_token(request), "base": BASE, "msg": _message(request, r),
         "fmt": lambda ts: timeutil.fmt_dt(int(ts), off) if ts else "-",
         "tz": timeutil.tz_label(off), "month_label": timeutil.month_label,
         "profile": current_profile(), "template_ok": docgen.template_ok(), **ctx},
        status_code=status_code,
    )


def _month_or_404(r: Reporter, month: str) -> str:
    if not timeutil.parse_month(month):
        raise HTTPException(404)
    t = timeutil.local_today(_off(r))
    if month > f"{t.year}-{t.month:02d}":
        raise HTTPException(404)
    return month


def _clean(text: str | None, limit: int = TEXT_MAX) -> str:
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    return text.strip()[:limit]


def _image(r: Reporter, file: UploadFile | None) -> tuple[bytes, str] | None:
    if file is None or not file.filename:
        return None
    limit = r.cfg.REPORT_UPLOAD_MAX_MB * 1024 * 1024
    data = file.file.read(limit + 1)
    if len(data) > limit:
        raise ImageError("img_big")
    if data.startswith(PNG):
        mime = "image/png"
    elif data.startswith(JPEG):
        mime = "image/jpeg"
    else:
        raise ImageError("img_type")
    if not docgen.image_ok(data):
        raise ImageError("img_bad")
    return data, mime


# ---- overview --------------------------------------------------------------------
@router.get("")
def index(request: Request, user: User = Depends(require_login)):
    r = reporter()
    t = timeutil.local_today(_off(r))
    days = [t.fromordinal(t.toordinal() - i).isoformat() for i in range(1, 29)]
    statuses = r.store.collected_days(days)
    recent = [{"day": d, **statuses.get(d, {"status": "missing"})} for d in days]
    return _page(request, r, "index.html", problem=setup_problem(r), settings=r.settings(),
                 is_admin=_is_admin(user), reports=r.store.list_reports(), recent=recent,
                 default_month=timeutil.last_full_month(_off(r)))


@router.post("/open")
def open_month(request: Request, user: User = Depends(require_login), csrf_token: str = Form(...),
               month: str = Form(default="")):
    verify_csrf(request, csrf_token)
    month = month.strip()
    if not timeutil.parse_month(month):
        return _go(BASE, "bad_month")
    return _go(f"{BASE}/{month}")


# ---- settings (stored token, admins only) ---------------------------------------------
def _settings_page(request: Request, r: Reporter, status_code: int = 200, **kw):
    kw.setdefault("checks", None)
    kw.setdefault("error", None)
    return _page(request, r, "settings.html", status_code, problem=setup_problem(r), s=r.settings(), **kw)


@router.get("/settings")
def settings_page(request: Request, user: User = Depends(require_login)):
    r = reporter()
    if not _is_admin(user):
        return _go(BASE, "admin_only")
    return _settings_page(request, r)


@router.post("/settings")
def save_settings(request: Request, user: User = Depends(require_login), csrf_token: str = Form(...),
                  tenant: str = Form(default=""), token: str = Form(default="")):
    verify_csrf(request, csrf_token)
    r = reporter()
    if not _is_admin(user):
        return _go(BASE, "admin_only")
    if setup_problem(r):
        return _settings_page(request, r, 400)
    tenant, token = tenant.strip().lower(), token.strip()
    error = tenant_token_error_message(tenant, token)
    if not error:
        try:
            base_url(tenant)
        except NetskopeApiError as exc:
            error = str(exc)
    if error:
        return _settings_page(request, r, 400, error=error)

    client = r.cfg.client_factory(tenant, token)
    try:
        checks = api.check_permissions(client, int(time.time()))
    finally:
        client.close()
    if not any(c["ok"] for c in checks):
        audit.log("report_token_rejected", user=user.username, ip=_ip(request), tenant=tenant)
        return _settings_page(request, r, 400, checks=checks,
                              error=checks[0].get("detail") or "The token could not be verified.")
    now = int(time.time())
    r.store.set_settings(tenant=tenant, token_enc=crypto.encrypt(r.cfg.REPORT_KEY, token),
                         token_fp=audit.fingerprint(token), set_by=user.username, set_at=now, last_ok=now,
                         last_error="")
    audit.log("report_token_saved", user=user.username, ip=_ip(request), tenant=tenant,
              token_fp=audit.fingerprint(token))
    if r.cfg.REPORT_SCHEDULER:
        r.start_scheduler()
    return _settings_page(request, r, checks=checks, saved=True)


@router.post("/settings/clear")
def clear_settings(request: Request, user: User = Depends(require_login), csrf_token: str = Form(...)):
    verify_csrf(request, csrf_token)
    if not _is_admin(user):
        raise HTTPException(403)
    reporter().store.set_settings(token_enc=None, token_fp=None)
    audit.log("report_token_removed", user=user.username, ip=_ip(request))
    return _go(f"{BASE}/settings", "removed_token")


@router.post("/collect-daily")
def collect_daily(request: Request, user: User = Depends(require_login), csrf_token: str = Form(...)):
    verify_csrf(request, csrf_token)
    res = reporter().run_daily()
    if res.get("skipped"):
        return _go(BASE, "daily_skipped")
    return _go(BASE, "daily_done", ok=res["collected"], fail=res["failed"])


# ---- month page ------------------------------------------------------------------
def _month_context(r: Reporter, month: str):
    rep = r.store.get_report(month)
    saved = r.store.get_inputs(month)
    vals = docgen.inputs_with_defaults(month, saved, r.store.latest_inputs_before(month), _off(r))
    data = rep["data"] if rep and rep.get("data") else None
    if data:  # 3.1 / 3.2 follow the policy list saved for this report (no new collection needed)
        data = analysis.regroup(data, analysis.parse_policy_list(vals.get("strict_policies")))
    changes = r.store.list_changes(month)
    recs = docgen.recommendations(data, saved, vals.get("exclude_uninstalled") == "1") if data else []
    view = docgen.build_context(data, vals, recs, changes, _off(r)) if data else None
    slots = [{"key": key, "label": label, "section": section, "asset": r.store.slot_asset(month, key)}
             for key, (label, section) in docgen.SLOTS.items()]
    return rep, data, vals, view, slots, changes, recs, saved


@router.get("/asset/{aid}")
def asset(aid: str, user: User = Depends(require_login)):
    if not re.fullmatch(r"[0-9a-f]{32}", aid or ""):
        raise HTTPException(404)
    a = reporter().store.get_asset(aid)
    if not a or not os.path.isfile(a["path"]):
        raise HTTPException(404)
    return FileResponse(a["path"], media_type=a["mime"], headers={"Cache-Control": "no-store"})


@router.get("/{month}")
def month_page(request: Request, month: str, user: User = Depends(require_login)):
    r = reporter()
    month = _month_or_404(r, month)
    rep, data, vals, view, slots, changes, recs, saved = _month_context(r, month)
    off = _off(r)
    month_end = timeutil.month_bounds(month, off)[1]
    return _page(request, r, "month.html", month=month, title=timeutil.month_label(month), rep=rep, data=data,
                 vals=vals, view=view, slots=slots, changes=changes, recs=recs, recs_edited="recs_json" in saved,
                 configured=r.configured(), problem=setup_problem(r),
                 month_end_text=timeutil.fmt_dt(month_end, off), month_done=month_end <= time.time(),
                 upload_mb=r.cfg.REPORT_UPLOAD_MAX_MB)


@router.post("/{month}/collect")
def collect(request: Request, month: str, user: User = Depends(require_login), csrf_token: str = Form(...),
            ref_option: str = Form(default="A")):
    verify_csrf(request, csrf_token)
    r = reporter()
    month = _month_or_404(r, month)
    option = "B" if ref_option == "B" else "A"
    page = f"{BASE}/{month}"
    if option == "A" and timeutil.month_bounds(month, _off(r))[1] > time.time():
        return _go(page, "month_open")
    if not r.configured():
        return _go(page, "not_configured")
    if not r.start_month(month, user.username, option):
        return _go(page, "collect_running")
    audit.log("report_collect_started", user=user.username, ip=_ip(request), month=month, option=option)
    return _go(page, "collect_started")


@router.get("/{month}/status")
def status(month: str, user: User = Depends(require_login)):
    r = reporter()
    month = _month_or_404(r, month)
    rep = r.store.get_report(month) or {}
    return JSONResponse({"status": rep.get("status", "empty"), "progress": rep.get("progress", ""),
                         "error": rep.get("error", "")})


@router.post("/{month}/inputs")
async def save_inputs(request: Request, month: str, user: User = Depends(require_login)):
    """Typed values (docgen.TEXT_INPUTS): licence total, names, the 3.1 policy list. Not on the page
    today; kept so a form or a script can set them, and values carry over to later months."""
    form = await request.form()
    verify_csrf(request, str(form.get("csrf_token") or ""))
    r = reporter()
    month = _month_or_404(r, month)
    values = {key: _clean(str(form.get(key) or ""), TEXT_MAX if key in docgen.LONG_INPUTS else 200)
              for key, _label, _default in docgen.TEXT_INPUTS if key in form}
    r.store.set_inputs(month, values)
    audit.log("report_inputs_saved", user=user.username, month=month, fields=len(values))
    return _go(f"{BASE}/{month}")


@router.post("/{month}/options")
def save_options(request: Request, month: str, user: User = Depends(require_login), csrf_token: str = Form(...),
                 exclude_uninstalled: str = Form(default=""), next: str = Form(default="")):
    verify_csrf(request, csrf_token)
    r = reporter()
    month = _month_or_404(r, month)
    value = "1" if exclude_uninstalled == "1" else "0"
    r.store.set_inputs(month, {"exclude_uninstalled": value})
    audit.log("report_options_saved", user=user.username, month=month, exclude_uninstalled=value)
    return _go(f"{BASE}/{month}" + ("/preview" if next == "preview" else ""),
               "filter_on" if value == "1" else "filter_off")


@router.get("/{month}/hits.json")
def export_hits(month: str, user: User = Depends(require_login)):
    """The daily data behind the chapter 3 session hits: per day, policy and app the events (hits) and
    sessions, users per policy, and which days were collected. Totals are computed as in the report."""
    r = reporter()
    month = _month_or_404(r, month)
    days = timeutil.days_of_month(month)
    raw = r.store.export_days(days)
    ok_days = [d["day"] for d in raw["days"] if d["status"] == "ok"]
    totals: dict[str, dict] = {}
    for h in raw["hits"]:
        t = totals.setdefault(h["policy"], {"policy": h["policy"], "hits": 0, "sessions": 0, "users": set(), "days": set()})
        t["hits"] += h["hits"]
        t["sessions"] += h["sessions"]
        t["days"].add(h["day"])
    for u in raw["policy_users"]:
        totals.setdefault(u["policy"], {"policy": u["policy"], "hits": 0, "sessions": 0, "users": set(), "days": set()})
        totals[u["policy"]]["users"].add(u["user"].lower())
    out = {
        "month": month,
        "timezone": timeutil.tz_label(_off(r)),
        "definitions": {
            "hits": "network events (log records) matching the policy: count(id)",
            "sessions": "connections inside those records: sum(num_sessions)",
            "unique_users": "distinct usernames (case-insensitive) with at least one event in the covered days",
            "day": "00:00 to 24:00 local time; an event counts on the day Netskope logged it (when the connection closed)",
        },
        "covered_days": ok_days,
        "missing_days": [d for d in days if d not in ok_days],
        "day_status": raw["days"],
        "totals_per_policy": sorted(
            ({"policy": t["policy"], "hits": t["hits"], "sessions": t["sessions"], "unique_users": len(t["users"]),
              "days_with_traffic": len(t["days"])} for t in totals.values()), key=lambda t: t["policy"].lower()),
        "daily": raw["hits"],
        "daily_users": raw["policy_users"],
    }
    audit.log("report_hits_exported", user=user.username, month=month)
    return Response(json.dumps(out, ensure_ascii=False, indent=2), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="npa_hits_{month}.json"'})


@router.post("/{month}/upload")
def upload(request: Request, month: str, user: User = Depends(require_login), csrf_token: str = Form(...),
           slot: str = Form(default=""), image: UploadFile | None = File(default=None)):
    verify_csrf(request, csrf_token)
    r = reporter()
    month = _month_or_404(r, month)
    page = f"{BASE}/{month}"
    if slot not in docgen.SLOTS:
        raise HTTPException(400)
    try:
        img = _image(r, image)
    except ImageError as e:
        return _go(page, str(e), "#captures")
    if not img:
        return _go(page, "img_none", "#captures")
    r.store.remove_slot(month, slot)
    aid = r.store.add_asset(month, slot, image.filename or "", img[1], img[0], user.username)
    audit.log("report_capture_uploaded", user=user.username, month=month, slot=slot, asset=aid, bytes=len(img[0]))
    return _go(page, "img_saved", "#captures")


@router.post("/{month}/upload/remove")
def remove_upload(request: Request, month: str, user: User = Depends(require_login), csrf_token: str = Form(...),
                  slot: str = Form(default="")):
    verify_csrf(request, csrf_token)
    r = reporter()
    month = _month_or_404(r, month)
    if slot not in docgen.SLOTS:
        raise HTTPException(400)
    r.store.remove_slot(month, slot)
    audit.log("report_capture_removed", user=user.username, month=month, slot=slot)
    return _go(f"{BASE}/{month}", anchor="#captures")


@router.post("/{month}/changes")
def add_change(request: Request, month: str, user: User = Depends(require_login), csrf_token: str = Form(...),
               day: str = Form(default=""), activity: str = Form(default=""), description: str = Form(default=""),
               requestor: str = Form(default=""), before: UploadFile | None = File(default=None),
               after: UploadFile | None = File(default=None)):
    verify_csrf(request, csrf_token)
    r = reporter()
    month = _month_or_404(r, month)
    page = f"{BASE}/{month}"
    day = day.strip()
    row = {"day": day, "activity": _clean(activity, 200), "description": _clean(description, 1000),
           "requestor": _clean(requestor, 200)}
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day) or not day.startswith(month) or not row["activity"]:
        return _go(page, "change_bad", "#changes")
    try:
        for side, f in (("before", before), ("after", after)):
            img = _image(r, f)
            if img:
                row[side + "_asset"] = r.store.add_asset(month, "change_" + side, f.filename or "", img[1], img[0],
                                                         user.username)
    except ImageError as e:
        return _go(page, str(e), "#changes")
    cid = r.store.add_change(month, row, user.username)
    audit.log("report_change_added", user=user.username, month=month, change=cid)
    return _go(page, anchor="#changes")


@router.post("/{month}/changes/{cid}/delete")
def delete_change(request: Request, month: str, cid: int, user: User = Depends(require_login),
                  csrf_token: str = Form(...)):
    verify_csrf(request, csrf_token)
    r = reporter()
    month = _month_or_404(r, month)
    if r.store.delete_change(month, cid):
        audit.log("report_change_deleted", user=user.username, month=month, change=cid)
    return _go(f"{BASE}/{month}", anchor="#changes")


@router.post("/{month}/recs")
async def save_recs(request: Request, month: str, user: User = Depends(require_login)):
    form = await request.form()
    verify_csrf(request, str(form.get("csrf_token") or ""))
    r = reporter()
    month = _month_or_404(r, month)
    acts, descs, refs = (form.getlist(k) for k in ("activity", "description", "ref"))
    recs = []
    for a, d, ref in zip(acts, descs, refs):
        a, d, ref = _clean(str(a), 200), _clean(str(d), 1500), _clean(str(ref), 60)
        if a or d:
            recs.append({"activity": a, "description": d, "ref": ref})
    r.store.set_inputs(month, {"recs_json": json.dumps(recs, ensure_ascii=False)})
    audit.log("report_recs_saved", user=user.username, month=month, rows=len(recs))
    return _go(f"{BASE}/{month}", "recs_saved", "#recs")


@router.post("/{month}/recs/reset")
def reset_recs(request: Request, month: str, user: User = Depends(require_login), csrf_token: str = Form(...)):
    verify_csrf(request, csrf_token)
    r = reporter()
    month = _month_or_404(r, month)
    r.store.delete_input(month, "recs_json")
    return _go(f"{BASE}/{month}", "recs_reset", "#recs")


@router.get("/{month}/preview")
def preview(request: Request, month: str, user: User = Depends(require_login)):
    r = reporter()
    month = _month_or_404(r, month)
    rep, data, vals, view, slots, changes, recs, _ = _month_context(r, month)
    if not view:
        return _go(f"{BASE}/{month}", "collect_first")
    return _page(request, r, "preview.html", month=month, v=view, data=data, slots={s["key"]: s for s in slots},
                 fallback=docgen.FALLBACK)


@router.post("/{month}/generate")
def generate(request: Request, month: str, user: User = Depends(require_login), csrf_token: str = Form(...)):
    verify_csrf(request, csrf_token)
    r = reporter()
    month = _month_or_404(r, month)
    rep, data, vals, view, slots, changes, recs, _ = _month_context(r, month)
    if not view:
        return _go(f"{BASE}/{month}", "collect_first")
    if not docgen.template_ok():
        return _go(f"{BASE}/{month}", "no_template")
    paths = {s["key"]: (s["asset"] or {}).get("path") for s in slots}

    def asset_path(aid):
        a = r.store.get_asset(aid) if aid else None
        return a["path"] if a else None

    name = f"{current_profile().file_prefix}_{month}.docx"
    out = os.path.join(r.store.out_dir, name)
    docgen.render(view, paths.get, asset_path, out)
    audit.log("report_generated", user=user.username, ip=_ip(request), month=month)
    return FileResponse(out, media_type=DOCX_MIME, filename=name, headers={"Cache-Control": "no-store"})
