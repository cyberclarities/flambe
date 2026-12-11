"""Sign-in sits behind one interface, so Azure SSO through Entra ID (OpenID Connect)
is a configuration change later, not a rewrite. Roles live in Flambe, not in the
sign-in method, so switching providers doesn't touch permissions or history."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Protocol

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import User
from . import passwords


class SignInError(Exception):
    """Message is safe to show; it never says whether the username exists."""


GENERIC = "That username and password didn't match, or the account is locked."


class AuthProvider(Protocol):
    name: str

    def password_sign_in_enabled(self) -> bool: ...

    def authenticate(self, session: Session, username: str, password: str) -> User: ...


class LocalProvider:
    name = "local"

    def password_sign_in_enabled(self) -> bool:
        return True

    def authenticate(self, session: Session, username: str, password: str) -> User:
        st = get_settings()
        user = session.scalars(
            select(User).where(func.lower(User.username) == username.strip().lower())
        ).first()
        now = datetime.now(timezone.utc)
        ok = passwords.verify(user.password_hash if user else None, password)
        if user is None or user.auth_source != "local" or not user.is_active:
            raise SignInError(GENERIC)
        if user.locked_until and user.locked_until > now:
            raise SignInError(GENERIC)
        if not ok:
            user.failed_logins += 1
            if user.failed_logins >= st.lockout_threshold:
                user.locked_until = now + timedelta(minutes=st.lockout_minutes)
                user.failed_logins = 0
            session.commit()
            raise SignInError(GENERIC)
        user.failed_logins = 0
        user.locked_until = None
        if passwords.needs_rehash(user.password_hash):
            user.password_hash = passwords.hash_password(password)
        return user


class EntraProvider:
    """Phase 4. OIDC authorization-code flow against Entra ID; roles mapped from group
    membership; local accounts disabled except break-glass. Not built yet."""

    name = "entra"

    def password_sign_in_enabled(self) -> bool:
        return False

    def authenticate(self, session: Session, username: str, password: str) -> User:
        raise SignInError("Single sign-on is not configured yet.")


def get_provider() -> AuthProvider:
    mode = get_settings().auth_mode
    if mode == "local":
        return LocalProvider()
    if mode == "entra":
        return EntraProvider()
    raise RuntimeError(f"unknown FLAMBE_AUTH_MODE {mode!r}")
