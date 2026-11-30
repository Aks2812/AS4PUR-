"""AS4PUR's audit log, called the way the shared reporting code calls it.

collector.py runs on background threads, so every entry opens its own short DB
session. `detail` is "key=value; ..." built from the keyword arguments; callers
never pass a token (only its fingerprint).
"""
from __future__ import annotations

import hashlib
import logging

from ...audit.service import log_event
from ...db import SessionLocal

_log = logging.getLogger("as4pur.reporting")


def fingerprint(secret: str) -> str:
    """Short, non-reversible identifier for a token (for correlating events)."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:10]


def log(action: str, user: str | None = None, ip: str | None = None, tenant: str | None = None,
        outcome: str = "success", **detail) -> None:
    text = "; ".join(f"{k}={str(v)[:200]}" for k, v in detail.items() if v is not None) or None
    if action.endswith(("_failed", "_rejected")):
        outcome = "failure"
    try:
        with SessionLocal() as db:
            log_event(db, action=action, outcome=outcome, actor_username=user, tenant=tenant,
                      detail=text, source_ip=ip)
    except Exception:          # an audit write must never break a collection
        _log.exception("could not write audit entry %s", action)
