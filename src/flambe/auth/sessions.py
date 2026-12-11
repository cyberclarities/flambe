"""Server-side web sessions. The cookie holds a random token; the database holds its
hash, so a stolen database copy can't be replayed as a session."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import User, WebSession

COOKIE = "flambe_session"


def _hash(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def create(session: Session, user: User, source_ip: str | None) -> tuple[WebSession, str]:
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    ws = WebSession(
        token_hash=_hash(token),
        user_id=user.id,
        csrf_token=secrets.token_urlsafe(32),
        mfa_passed=False,
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=get_settings().session_hours),
        source_ip=source_ip,
    )
    session.add(ws)
    session.flush()
    return ws, token


def rotate(session: Session, ws: WebSession) -> str:
    """New token after a privilege change (passing MFA), against session fixation."""
    token = secrets.token_urlsafe(32)
    ws.token_hash = _hash(token)
    ws.csrf_token = secrets.token_urlsafe(32)
    return token


def lookup(session: Session, token: str | None) -> WebSession | None:
    if not token:
        return None
    ws = session.scalars(select(WebSession).where(WebSession.token_hash == _hash(token))).first()
    if ws is None:
        return None
    now = datetime.now(timezone.utc)
    idle = timedelta(minutes=get_settings().session_idle_minutes)
    if ws.expires_at <= now or ws.last_seen_at + idle <= now or not ws.user.is_active:
        session.delete(ws)
        session.commit()
        return None
    ws.last_seen_at = now
    return ws


def destroy(session: Session, ws: WebSession) -> None:
    session.delete(ws)


def purge_expired(session: Session) -> None:
    session.execute(delete(WebSession).where(WebSession.expires_at <= datetime.now(timezone.utc)))
