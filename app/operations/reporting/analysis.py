"""Report logic (pure functions, no network). Report rules:

- Rules in scope: NPA rules whose name starts with "npa" (any case).
- Client / Clientless split from rule_data.access_method.
- Posture: COD / BYOD read from the device-classification name suffix.
  The "strict" policies (section 3.1, listed in the report profile) must allow COD and BYOD;
  every other rule COD only. Clientless-only rules: "Tidak berlaku".
- Hits = sessions (sum of num_sessions) from network events.
- Sensitive ports: SSH 22, RDP 3389, FTP 21, SMB 445, TELNET 23, LDAP 389, DNS 53 are never allowed,
  and no UDP port is allowed at all (rule 1.4).
  Database ports 5432, 1433, 1521, 3306 are allowed only when the destination is an IP
  inside the development subnets of the report profile (rule 1.5); a hostname destination is not verified.
- Inactive buckets (no overlap): active <= 14 days, 15-30 days, > 30 days before the reference date.
"""
from __future__ import annotations

import ipaddress
import re

from ..user_lookup.policy import app_name

DAY = 86400

HIGH_RISK_PORTS = {22: "SSH", 3389: "RDP", 21: "FTP", 445: "SMB", 23: "TELNET", 389: "LDAP", 53: "DNS"}
DB_PORTS = {5432: "PostgreSQL", 1433: "MS SQL", 1521: "Oracle", 3306: "MySQL"}
# Customer-specific values come from the report profile (profile.py), set by apply_profile().
DEV_SUBNETS: tuple[str, ...] = ()
_DEV_NETS: tuple = ()
REACCESS_HINT = "User terkait silakan request access ulang."

NA = "Tidak berlaku"


def _s(v) -> str:
    return "" if v is None else str(v).strip()


def is_npa_rule(name: str) -> bool:
    return _s(name).lower().startswith("npa")


# ---- device classification ---------------------------------------------------
def posture_of(name: str) -> str | None:
    """'MacOS-Posturing-COD' -> 'COD', 'iOS-Posturing-BYOD' -> 'BYOD'."""
    n = _s(name).upper()
    if re.search(r"(^|[^A-Z])BYOD$", n) or n.endswith("BYOD"):
        return "BYOD"
    if re.search(r"(^|[^A-Z])COD$", n):
        return "COD"
    return None


def access_label(methods) -> str:
    ms = [_s(m) for m in (methods or []) if _s(m)]
    if not ms:
        return "-"
    has_c, has_cl = "Client" in ms, "Clientless" in ms
    others = [m for m in ms if m not in ("Client", "Clientless")]
    base = "Client + Clientless" if has_c and has_cl else ("Client" if has_c else ("Clientless" if has_cl else ""))
    return ", ".join([x for x in [base] + others if x])


def is_clientless_only(methods) -> bool:
    ms = {_s(m) for m in (methods or []) if _s(m)}
    return bool(ms) and ms <= {"Clientless"}


def action_label(rd: dict) -> str:
    mca = rd.get("match_criteria_action") if isinstance(rd.get("match_criteria_action"), dict) else {}
    a = _s(mca.get("action_name")).lower()
    if a == "periodic_reauth":
        pr = rd.get("periodic_reauth") if isinstance(rd.get("periodic_reauth"), dict) else {}
        n, unit = _s(pr.get("reauth_interval")), _s(pr.get("reauth_interval_unit"))
        return f"Allow (re-auth {n} {unit})".replace("  ", " ").strip() if n else "Allow (re-auth)"
    return {"allow": "Allow", "block": "Block", "isolate": "Isolate"}.get(a, a.replace("_", " ").title() or "-")


def rule_view(raw: dict, tag_names: dict[str, str]) -> dict:
    """One NPA rule as the report needs it."""
    rd = raw.get("rule_data") if isinstance(raw.get("rule_data"), dict) else {}
    apps = []
    for n in rd.get("privateApps") or []:
        apps.append(app_name(n))
    for it in rd.get("privateAppsWithActivities") or []:
        if isinstance(it, dict):
            apps.append(app_name(it.get("appName")))
    apps = list(dict.fromkeys(a for a in apps if a))
    tags = [app_name(t) for t in rd.get("privateAppTags") or [] if app_name(t)]
    ids = [_s(x) for x in rd.get("device_classification_id") or [] if _s(x)]
    class_names = [tag_names.get(i, f"#{i}") for i in ids]
    builtin = rd.get("classification")
    builtin = [builtin] if isinstance(builtin, str) else (builtin or [])
    builtin = [_s(b).title() for b in builtin if _s(b)]
    am = rd.get("access_method") if isinstance(rd.get("access_method"), list) else []
    return {
        "rule_id": _s(raw.get("rule_id")),
        "name": _s(raw.get("rule_name")),
        "enabled": _s(raw.get("enabled")) in ("1", "true", "True"),
        "apps": apps,
        "app_tags": tags,
        "class_ids": ids,
        "class_names": class_names,
        "builtin_class": builtin,
        "postures": [p for p in ("COD", "BYOD") if p in {posture_of(n) for n in class_names}],
        "access": access_label(am),
        "clientless_only": is_clientless_only(am),
        "action": action_label(rd),
        "modify_time": _s(raw.get("modify_time")),
        "modify_by": _s(raw.get("modify_by")),
    }


# 3.1 highlights exactly these policies (default from the report profile); every other NPA
# policy is in 3.2. Editable per report ("3.1 policies" input); names match case-insensitively.
STRICT_POLICIES: tuple[str, ...] = ()


def apply_profile(p) -> None:
    """Install the customer-specific values of a profile.Profile (one process, one profile)."""
    global DEV_SUBNETS, _DEV_NETS, STRICT_POLICIES, REACCESS_HINT
    DEV_SUBNETS = tuple(p.dev_subnets)
    _DEV_NETS = tuple(ipaddress.ip_network(n, strict=False) for n in DEV_SUBNETS)
    STRICT_POLICIES = tuple(p.strict_policies)
    REACCESS_HINT = p.reaccess_hint


def parse_policy_list(text: str | None) -> tuple[str, ...]:
    items = [x.strip() for x in re.split(r"[,\n;]+", text or "") if x.strip()]
    return tuple(items) if items else STRICT_POLICIES


def is_strict(rule: dict, strict_policies=None) -> bool:
    if strict_policies is None:
        strict_policies = STRICT_POLICIES
    return rule["name"].strip().lower() in {p.lower() for p in strict_policies}


def posture_check(rule: dict, strict_policies=None) -> dict:
    """Section 3 row: classification text, Sesuai? and the reason."""
    group = "strict" if is_strict(rule, strict_policies) else "other"
    if rule["clientless_only"]:
        return {"group": group, "classification": NA, "sesuai": NA, "reason": "Akses clientless tanpa postur perangkat"}
    p = set(rule["postures"])
    names = ", ".join(rule["class_names"] + rule["builtin_class"])
    cls = ", ".join(rule["postures"]) if p else "Tidak ada"
    if names:
        cls += f" ({names})"
    if group == "strict":
        missing = [x for x in ("COD", "BYOD") if x not in p]
        ok = not missing
        reason = "" if ok else "Belum mencakup " + " dan ".join(missing)
    else:
        problems = []
        if "COD" not in p:
            problems.append("COD belum diterapkan")
        if "BYOD" in p:
            problems.append("BYOD tidak diizinkan untuk aplikasi ini")
        ok = not problems
        reason = "; ".join(problems)
    return {"group": group, "classification": cls, "sesuai": "Ya" if ok else "Tidak", "reason": reason}


def regroup(data: dict, strict_policies) -> dict:
    """Split the collected rules into 3.1 / 3.2 for the given policy names (no new API call)."""
    out = dict(data)
    rules = list(data.get("rules_strict") or []) + list(data.get("rules_other") or [])
    rules.sort(key=lambda r: r["name"].lower())
    groups = {"strict": [], "other": []}
    for r in rules:
        row = dict(r, **posture_check(r, strict_policies))
        groups[row["group"]].append(row)
    out["rules_strict"], out["rules_other"] = groups["strict"], groups["other"]
    out["recommendations"] = draft_recommendations(out)
    return out


# ---- device classification conditions -> plain words (Indonesian) ------------
_CHECK_TEXT = {
    "min_os_version_check": lambda p: f"versi OS minimal {p.get('min_os_version', '?')}",
    "process_check": lambda p: f"proses {p.get('process', '?')} berjalan",
    "av_check": lambda p: ("antivirus " + _s(p.get("product_name") or "apa pun")
                           + (", signature terbaru" if _s(p.get("signature_up_to_date")).lower() == "true" else "")),
    "file_check": lambda p: f"file {p.get('path') or p.get('file') or p.get('file_path') or '?'} ada",
    "registry_check": lambda p: f"registry {p.get('key') or p.get('registry_key') or '?'}"
                                + (f" = {p['value']}" if p.get("value") not in (None, "") else ""),
    "domain_check": lambda p: f"tergabung ke domain {p.get('domain') or p.get('domain_name') or '?'}",
    "encryption_check": lambda p: "disk terenkripsi",
    "firewall_check": lambda p: "firewall aktif",
    "certificate_check": lambda p: "sertifikat " + (_s(p.get("issuer") or p.get("subject") or p.get("cn")) or "terpasang"),
    "mdm_check": lambda p: "terdaftar di MDM " + _s(p.get("product_name") or p.get("mdm")),
}


def _generic_check(kind: str, params) -> str:
    if isinstance(params, dict) and params:
        inner = ", ".join(f"{k}={v}" for k, v in params.items())
        return f"{kind} ({inner})"
    return kind if params in (None, "", {}) else f"{kind} ({params})"


_WORDS = {"$and": " dan ", "$or": " atau "}


def _ct(node) -> tuple[str, str | None, int]:
    """(text, operator joining its parts, number of parts). Single-item groups collapse."""
    if isinstance(node, list):
        node = {"$and": node}
    if not isinstance(node, dict) or not node:
        return "", None, 0
    for op in ("$and", "$or"):
        if op in node and isinstance(node[op], list):
            parts = [p for p in (_ct(c) for c in node[op]) if p[0]]
            if len(parts) <= 1:
                return parts[0] if parts else ("", None, 0)
            texts = [t if (n <= 1 or o == op) else f"({t})" for t, o, n in parts]
            return _WORDS[op].join(texts), op, len(parts)
    out = []
    for kind, params in node.items():
        fn = _CHECK_TEXT.get(kind)
        try:
            out.append(fn(params if isinstance(params, dict) else {}) if fn else _generic_check(kind, params))
        except Exception:  # never drop a check because its shape was unexpected
            out.append(_generic_check(kind, params))
    return " dan ".join(out), "$and", len(out)


def condition_text(node) -> str:
    return _ct(node)[0]


OS_LABELS = {"windows": "Windows", "mac": "macOS", "ios": "iOS", "android": "Android", "linux": "Linux", "chromeos": "ChromeOS"}


def classification_rows(tags: list[dict], check_rules: dict[str, list[dict]], rules: list[dict]) -> list[dict]:
    """Section 3.3: classifications used by NPA rules, with their checks and policies."""
    used: dict[str, list[str]] = {}
    for r in rules:
        for i in r["class_ids"]:
            used.setdefault(i, []).append(r["name"])
    by_id = {_s(t.get("id")): t for t in tags if isinstance(t, dict)}
    rows = []
    for tid, policies in sorted(used.items(), key=lambda kv: _s(by_id.get(kv[0], {}).get("name")).lower()):
        t = by_id.get(tid, {})
        name = _s(t.get("name")) or f"#{tid}"
        checks = check_rules.get(name, [])
        oses = sorted({OS_LABELS.get(_s(c.get("os")).lower(), _s(c.get("os"))) for c in checks if _s(c.get("os"))})
        criteria = []
        for c in checks:
            txt = condition_text(c.get("conditions") or {}) or "-"
            os_l = OS_LABELS.get(_s(c.get("os")).lower(), _s(c.get("os")))
            criteria.append(f"{os_l}: {txt}" if len(checks) > 1 and os_l else txt)
        rows.append({
            "id": tid, "name": name, "posture": posture_of(name) or "-",
            "os": ", ".join(oses) or "-", "criteria": "; ".join(criteria) or "-",
            "policies": ", ".join(sorted(dict.fromkeys(policies))),
            "netskope_policies": [p for p in (t.get("policyNames") or []) if is_npa_rule(p)],
            "modified": _s(t.get("modifiedTime")), "modified_by": _s(t.get("modifiedBy")),
        })
    return rows


# ---- sensitive ports (4.3) ---------------------------------------------------
def parse_ports(spec) -> list[tuple[int, int]]:
    out = []
    for part in re.split(r"[,\s]+", _s(spec)):
        if not part:
            continue
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        if not m:
            continue
        lo = int(m.group(1))
        hi = int(m.group(2) or lo)
        if lo > hi:
            lo, hi = hi, lo
        if 0 <= lo <= 65535:
            out.append((lo, min(hi, 65535)))
    return out


def _host_kind(token: str):
    """('dev'|'outside'|'hostname', label) for one destination entry."""
    t = token.strip()
    try:
        net = ipaddress.ip_network(t, strict=False)
        return ("dev" if any(net.version == d.version and net.subnet_of(d) for d in _DEV_NETS) else "outside"), t
    except ValueError:
        pass
    m = re.fullmatch(r"([\d.]+)\s*-\s*([\d.]+)", t)
    if m:
        try:
            a, b = ipaddress.ip_address(m.group(1)), ipaddress.ip_address(m.group(2))
            for d in _DEV_NETS:
                if a in d and b in d:
                    return "dev", t
            return "outside", t
        except ValueError:
            pass
    return "hostname", t


def dev_subnet_of(token: str) -> str:
    try:
        net = ipaddress.ip_network(token.split("-")[0].strip(), strict=False)
    except ValueError:
        return ""
    for d in _DEV_NETS:
        if net.version == d.version and net.subnet_of(d):
            return str(d.network_address).rsplit(".", 1)[0] + ".x"
    return ""


def app_destination(app: dict) -> str:
    if app.get("clientless_access") and _s(app.get("real_host")):
        return _s(app.get("real_host"))
    return _s(app.get("host"))


def port_check(app: dict) -> dict:
    dest = app_destination(app)
    hosts = [h for h in re.split(r"[,\s]+", dest) if h]
    kinds = [_host_kind(h) for h in hosts]
    all_dev = bool(kinds) and all(k == "dev" for k, _ in kinds)
    any_outside = any(k == "outside" for k, _ in kinds)
    protos = app.get("protocols") or []
    ranges, specs, transports, udp, udp_ranges = [], [], [], [], []
    for p in protos:
        if not isinstance(p, dict):
            continue
        t = _s(p.get("transport")).upper()
        specs.append(f"{_s(p.get('port'))}/{t}" if t == "UDP" else _s(p.get("port")))
        transports.append(t)
        ranges.extend(parse_ports(p.get("port")))
        if t == "UDP" and _s(p.get("port")):
            udp.append(_s(p.get("port")))
            udp_ranges.extend(parse_ports(p.get("port")))

    def present(port: int) -> bool:
        return any(lo <= port <= hi for lo, hi in ranges)

    def label(port, svc):
        on_udp = any(lo <= port <= hi for lo, hi in udp_ranges)
        return f"{port} ({svc}{'/UDP' if on_udp else ''})"

    high = [label(p, svc) for p, svc in HIGH_RISK_PORTS.items() if present(p)]
    dbs = [label(p, svc) for p, svc in DB_PORTS.items() if present(p)]
    warnings, db_ok = [], []
    if high:
        warnings.append("Hapus port sensitif: " + ", ".join(high))
    # rule 1.4: no UDP in an app segment, whatever the port (sensitive ones are already named above)
    udp_rest = [u for u in udp if not (len(parse_ports(u)) == 1 and parse_ports(u)[0][0] == parse_ports(u)[0][1]
                                       and parse_ports(u)[0][0] in HIGH_RISK_PORTS)]
    if udp_rest:
        warnings.append("Hapus koneksi UDP: port " + ", ".join(udp_rest))
    if dbs:
        if all_dev:
            subnets = sorted({dev_subnet_of(h) for _, h in kinds} - {""})
            db_ok.append(f"Diizinkan (segmen development {', '.join(subnets)}): " + ", ".join(dbs))
        elif any_outside or not kinds:
            warnings.append("Hapus port database (di luar segmen development): " + ", ".join(dbs))
        else:
            warnings.append("Port database ke hostname, segmen development belum terverifikasi: " + ", ".join(dbs))
    return {
        "app": app_name(app.get("app_name")) or _s(app.get("name")),
        "app_id": _s(app.get("app_id") or app.get("id")),
        "host": ", ".join(hosts) or "-",          # ", " lets Word wrap long IP lists
        "ports": ", ".join(s for s in specs if s) or "-",
        "protocol": ", ".join(sorted(set(t for t in transports if t))) or "-",
        "access": "Clientless" if app.get("clientless_access") else "Client",
        "warning": "; ".join(warnings),
        "database": "; ".join(db_ok),
        "finding": bool(warnings),
    }


# ---- devices (1.3, 2.1, 2.2) -------------------------------------------------
def classification_label(custom: str, builtin) -> str:
    p = posture_of(custom)
    if p:
        return p
    b = _s(builtin)
    if b in ("1", "managed", "Managed"):
        return "Managed (tanpa COD/BYOD)"
    if b in ("0", "unmanaged", "Unmanaged"):
        return "Unmanaged"
    return b or "-"


def bucket(last_ts: int, ref_ts: int) -> str:
    if not last_ts:
        return "d30"
    days = (ref_ts - last_ts) / DAY
    if days <= 14:
        return "active"
    if days <= 30:
        return "d15_30"
    return "d30"


def not_in_use(d: dict) -> bool:
    """Client status Uninstalled or Removed: the device no longer uses Netskope (1.2 leaves it out)."""
    status = f"{d.get('last_event_name', '')} {d.get('client_status', '')}".lower()
    return bool(d.get("uninstalled")) or "uninstall" in status or "remov" in status


def client_usage(devices: list[dict]) -> dict:
    """1.2: devices and users that use Netskope Client, and the ones left out (Uninstalled / Removed)."""
    def users(rows):
        return {(d.get("user") or "").strip().lower() for d in rows if (d.get("user") or "").strip()}

    used = [d for d in devices if not not_in_use(d)]
    gone = [d for d in devices if not_in_use(d)]
    u_used, u_gone = users(used), users(gone)
    return {"devices": len(used), "users": len(u_used),
            "gone_devices": len(gone), "gone_users": len(u_gone),
            "gone_users_still_using": len(u_gone & u_used),
            "total_devices": len(devices), "total_users": len(u_used | u_gone)}


def client_devices(devices: list[dict], fmt) -> list[dict]:
    """1.2 device list: every device in client status, left-out ones (Uninstalled / Removed) first."""
    rows = [{"user": d.get("user") or "-", "hostname": d.get("hostname") or "-", "os": d.get("os") or "-",
             "status": d.get("client_status") or "-", "event": d.get("last_event_name") or "-",
             "last_event_text": fmt(d.get("last_event")), "counted": not not_in_use(d)} for d in devices]
    return sorted(rows, key=lambda r: (r["counted"], r["user"].lower(), r["hostname"].lower()))


def utilization(devices: list[dict]) -> dict:
    total = len(devices)
    counts = {"active": 0, "d15_30": 0, "d30": 0}
    for d in devices:
        counts[d["bucket"]] += 1

    def pct(n):
        return round(100.0 * n / total, 1) if total else 0.0

    return {"total": total, **counts, **{f"{k}_pct": pct(v) for k, v in counts.items()}}


# ---- 6: recommendations drafted from the findings ----------------------------
def draft_recommendations(data: dict) -> list[dict]:
    recs = []
    d15 = data.get("devices_15_30") or []
    d30 = data.get("devices_30") or []
    if d15:
        users = len({(d.get("user") or d.get("hostname") or "").lower() for d in d15})
        recs.append({"activity": "Restriksi user inactive > 14 hari",
                     "description": f"Menambahkan {users} user dengan last event > 14 hari ke policy RTP \"deny any\".",
                     "ref": "Bagian 2.1"})
    if d30:
        recs.append({"activity": "Penonaktifan client user inactive > 30 hari",
                     "description": f"Configure devices > disable all client services untuk {len(d30)} perangkat. "
                                    + REACCESS_HINT,
                     "ref": "Bagian 2.2"})
    for sec, key in (("Bagian 3.1", "rules_strict"), ("Bagian 3.2", "rules_other")):
        bad = [r for r in data.get(key) or [] if r.get("sesuai") == "Tidak"]
        for r in bad:
            recs.append({"activity": "Penyesuaian device classification",
                         "description": f"Policy {r['name']}: {r['reason']}.", "ref": sec})
    zero = [r["name"] for r in data.get("hits") or [] if r.get("enabled") and not r.get("sessions")]
    if zero:
        recs.append({"activity": "Review policy RTP unused",
                     "description": f"Review kebutuhan {len(zero)} policy unused (0 session hits): " + ", ".join(zero) + ".",
                     "ref": "Bagian 3"})
    for p in [p for p in data.get("ports") or [] if p.get("finding")]:
        recs.append({"activity": "Pembatasan port sensitif",
                     "description": f"Private app {p['app']} ({p['host']}): {p['warning']}.", "ref": "Bagian 4.1"})
    return recs
