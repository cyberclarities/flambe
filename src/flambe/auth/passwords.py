"""Argon2id password hashing."""

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_ph = PasswordHasher()  # argon2-cffi defaults to Argon2id with RFC 9106 low-memory profile
_DUMMY = _ph.hash("flambe-timing-equaliser")

MIN_LENGTH = 14


class WeakPassword(ValueError):
    pass


def check_strength(pw: str) -> None:
    if len(pw) < MIN_LENGTH:
        raise WeakPassword(f"Use at least {MIN_LENGTH} characters. A passphrase works well.")
    if len(set(pw)) < 6:
        raise WeakPassword("That password repeats too few characters.")


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify(stored: str | None, pw: str) -> bool:
    """Constant-ish time: always runs one Argon2 verify, even for unknown users."""
    try:
        return _ph.verify(stored or _DUMMY, pw) and stored is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(stored: str) -> bool:
    return _ph.check_needs_rehash(stored)
