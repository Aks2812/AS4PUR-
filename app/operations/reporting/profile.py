"""
Customer-specific settings of the Monthly Report, kept OUT of the repository.

The code is generic; who the report is for lives in two files on the server
(both under ./data/ by default, which git ignores):

- the Word template (AS4PUR_REPORT_TEMPLATE_PATH, default ./data/report_template.docx)
- an optional JSON profile (AS4PUR_REPORT_PROFILE_PATH, default ./data/report_profile.json):

    {
      "customer_name": "PT Example Tbk",
      "strict_policies": ["NPA-App-A-Client", "NPA-App-B-Client"],
      "dev_subnets": ["10.10.1.0/24", "10.10.2.0/24"],
      "reaccess_hint": "User terkait silakan request access ulang melalui portal internal.",
      "file_prefix": "Laporan_Bulanan_ZTNA_Example"
    }

  customer_name   shown on the preview cover (the template has its own cover text)
  strict_policies section 3.1: policies that must allow COD and BYOD; every
                  other NPA policy is in 3.2 (COD only). Editable per report.
  dev_subnets     database ports are allowed only towards these subnets.
  reaccess_hint   last sentence of the "> 30 days inactive" recommendation.
  file_prefix     name of the downloaded .docx, before "_YYYY-MM.docx".

A missing profile means no strict policies and no development subnets.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
from dataclasses import dataclass

log = logging.getLogger("as4pur.reporting")


@dataclass(frozen=True)
class Profile:
    customer_name: str = ""
    strict_policies: tuple[str, ...] = ()
    dev_subnets: tuple[str, ...] = ()
    reaccess_hint: str = "User terkait silakan request access ulang."
    file_prefix: str = "Laporan_Bulanan_ZTNA"


def _strings(v) -> tuple[str, ...]:
    if not isinstance(v, list):
        return ()
    return tuple(str(x).strip() for x in v if str(x).strip())


def _safe_name(v) -> str:
    """Letters, digits, '-', '_' and '.' only: the prefix goes into a download file name."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(v or "").strip()).strip("._")[:80]


def load(path: str) -> Profile:
    if not path or not os.path.isfile(path):
        return Profile()
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        log.warning("report profile %s could not be read; using an empty profile", path)
        return Profile()
    if not isinstance(raw, dict):
        return Profile()
    nets = []
    for n in _strings(raw.get("dev_subnets")):
        try:
            nets.append(str(ipaddress.ip_network(n, strict=False)))
        except ValueError:
            log.warning("report profile: ignoring invalid subnet %r", n)
    p = Profile()
    return Profile(
        customer_name=str(raw.get("customer_name") or "").strip(),
        strict_policies=_strings(raw.get("strict_policies")),
        dev_subnets=tuple(nets),
        reaccess_hint=str(raw.get("reaccess_hint") or "").strip() or p.reaccess_hint,
        file_prefix=_safe_name(raw.get("file_prefix")) or p.file_prefix,
    )
