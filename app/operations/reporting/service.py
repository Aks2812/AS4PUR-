"""
The one Reporter of this process (store + daily scheduler), built from
app/config.py. Single worker only (worker_guard.py), so one scheduler thread.

Who the report is for (Word template, customer name, section 3.1 policies,
development subnets) is NOT in the code: it is read from files on the server,
see profile.py.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Callable

from ...config import settings
from ..user_lookup.client import TenantClient
from . import analysis, crypto, docgen
from . import profile as _profile
from .collector import Reporter
from .store import ReportStore


@dataclass
class ReportConfig:
    REPORT_KEY: str
    REPORT_UTC_OFFSET_H: int
    REPORT_SCHEDULER: bool
    REPORT_UPLOAD_MAX_MB: int
    # (tenant, token) -> client with .request(method, path, params=, json=) and .close()
    client_factory: Callable = TenantClient


_lock = threading.Lock()
_reporter: Reporter | None = None
_current: _profile.Profile = _profile.Profile()


def config_from_settings() -> ReportConfig:
    return ReportConfig(
        REPORT_KEY=settings.report_key.strip(),
        REPORT_UTC_OFFSET_H=settings.report_utc_offset_h,
        REPORT_SCHEDULER=settings.report_scheduler,
        REPORT_UPLOAD_MAX_MB=settings.report_upload_max_mb,
    )


def use_profile(p: _profile.Profile, template_path: str) -> None:
    """Install the customer-specific settings (tests call this with their own values)."""
    global _current
    _current = p
    analysis.apply_profile(p)
    docgen.TEMPLATE = template_path


def current_profile() -> _profile.Profile:
    return _current


def reporter() -> Reporter:
    global _reporter
    with _lock:
        if _reporter is None:
            use_profile(_profile.load(settings.report_profile_path), settings.report_template_path)
            store = ReportStore(settings.report_db_path, settings.report_data_dir)
            store.reset_stuck()          # a collection cut off by a restart is shown as failed, not running
            _reporter = Reporter(config_from_settings(), store)
        return _reporter


def set_reporter(r: Reporter | None) -> None:
    """Tests swap in a Reporter with a fake client factory and temporary paths."""
    global _reporter
    with _lock:
        if _reporter is not None and _reporter is not r:
            _reporter.stop()
        _reporter = r


def start_background() -> None:
    """Called from the app's lifespan: start the daily collection when a valid key is set."""
    r = reporter()
    if r.cfg.REPORT_SCHEDULER and crypto.key_ok(r.cfg.REPORT_KEY):
        r.start_scheduler()


def stop_background() -> None:
    if _reporter is not None:
        _reporter.stop()


def setup_problem(r: Reporter) -> str | None:
    key = r.cfg.REPORT_KEY
    if not key:
        return "missing_key"
    if not crypto.key_ok(key):
        return "bad_key"
    return None
