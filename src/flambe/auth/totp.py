"""TOTP multi-factor (RFC 6238), required for every account."""

from __future__ import annotations

import time

import pyotp
import segno


def new_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, username: str, issuer: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def qr_svg(uri: str) -> str:
    return segno.make(uri, error="m").svg_inline(scale=5, dark="#22262C", light="#ffffff")


def verify(secret: str, code: str, last_step: int | None, now: float | None = None) -> int | None:
    """Return the accepted time step, or None. Accepts one step of clock drift either
    way, and refuses a code from a step already used (no replay)."""
    code = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(code) != 6:
        return None
    t = pyotp.TOTP(secret)
    now = time.time() if now is None else now
    current = int(now // t.interval)
    for step in (current, current - 1, current + 1):
        if last_step is not None and step <= last_step:
            continue
        if pyotp.utils.strings_equal(t.generate_otp(step), code):
            return step
    return None
