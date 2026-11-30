"""Encryption of the stored Netskope token (Fernet: AES-128-CBC + HMAC-SHA256).

The key comes from AS4PUR_REPORT_KEY and is never stored next to the data.
Generate one with:  python scripts/gen_report_key.py
"""
from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken


class KeyError_(RuntimeError):
    pass


def new_key() -> str:
    return Fernet.generate_key().decode()


def _fernet(key: str) -> Fernet:
    if not key:
        raise KeyError_("PORTAL_REPORT_KEY is not set.")
    try:
        return Fernet(key.encode() if isinstance(key, str) else key)
    except (ValueError, TypeError) as e:
        raise KeyError_("PORTAL_REPORT_KEY is not a valid key (use: python manage.py gen-report-key).") from e


def key_ok(key: str) -> bool:
    try:
        _fernet(key)
        return True
    except KeyError_:
        return False


def encrypt(key: str, plaintext: str) -> str:
    return _fernet(key).encrypt(plaintext.encode("utf-8")).decode()


def decrypt(key: str, token: str) -> str:
    try:
        return _fernet(key).decrypt(token.encode()).decode("utf-8")
    except InvalidToken as e:
        raise KeyError_("The stored token cannot be decrypted with the current PORTAL_REPORT_KEY. "
                        "Save the token again.") from e
