"""API tokens: personal (CLI), per-app ingest (CI pipelines), and service (e.g. Skerry).
Stored as SHA-256 hashes, shown once, always expire, revocable."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import ApiToken, TokenKind

DEFAULT_DAYS = {TokenKind.personal: 90, TokenKind.app_ingest: 365, TokenKind.service: 90}
DEFAULT_SCOPES = {
    TokenKind.personal: ["user"],  # acts with the owner's role
    TokenKind.app_ingest: ["sbom:write"],
    TokenKind.service: ["risks:read"],
}


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create(
    session: Session,
    kind: TokenKind,
    name: str,
    *,
    user_id: int | None = None,
    app_id: int | None = None,
    scopes: list[str] | None = None,
    days: int | None = None,
    created_by_id: int | None = None,
) -> tuple[ApiToken, str]:
    if kind == TokenKind.app_ingest and app_id is None:
        raise ValueError("an app ingest token needs an app")
    if kind == TokenKind.personal and user_id is None:
        raise ValueError("a personal token needs a user")
    prefix = secrets.token_hex(4)
    plaintext = f"flb_{prefix}_{secrets.token_urlsafe(32)}"
    tok = ApiToken(
        name=name,
        kind=kind,
        prefix=prefix,
        token_hash=_hash(plaintext),
        user_id=user_id,
        app_id=app_id,
        scopes=scopes or DEFAULT_SCOPES[kind],
        expires_at=datetime.now(timezone.utc) + timedelta(days=days or DEFAULT_DAYS[kind]),
        created_by_id=created_by_id,
    )
    session.add(tok)
    session.flush()
    return tok, plaintext


def lookup(session: Session, plaintext: str) -> ApiToken | None:
    if not plaintext.startswith("flb_") or plaintext.count("_") < 2:
        return None
    prefix = plaintext.split("_", 2)[1]
    tok = session.scalars(select(ApiToken).where(ApiToken.prefix == prefix)).first()
    if tok is None or not hmac.compare_digest(tok.token_hash, _hash(plaintext)):
        return None
    now = datetime.now(timezone.utc)
    if tok.revoked_at is not None or tok.expires_at <= now:
        return None
    if tok.user is not None and not tok.user.is_active:
        return None
    tok.last_used_at = now
    return tok


def revoke(session: Session, tok: ApiToken) -> None:
    tok.revoked_at = datetime.now(timezone.utc)
