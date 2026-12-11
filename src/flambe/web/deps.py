"""Who is calling, and what they may do. One Principal type covers web sessions,
personal tokens, per-app ingest tokens and service tokens."""

from __future__ import annotations

import hmac
from dataclasses import dataclass, field

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .. import audit
from ..auth import sessions, tokens
from ..db import get_db
from ..models import ROLE_RANK, ApiToken, App, Role, TokenKind, User, WebSession


@dataclass
class Principal:
    actor: str
    user: User | None = None
    token: ApiToken | None = None
    web_session: WebSession | None = None
    scopes: list[str] = field(default_factory=list)

    @property
    def role(self) -> Role | None:
        if self.user is None:
            return None
        if self.token is not None and "user" not in self.scopes:
            return None
        return self.user.role

    def has_role(self, minimum: Role) -> bool:
        r = self.role
        return r is not None and ROLE_RANK[r] >= ROLE_RANK[minimum]

    @property
    def can_read(self) -> bool:
        return self.has_role(Role.viewer)

    @property
    def can_triage(self) -> bool:
        return self.has_role(Role.analyst)

    @property
    def is_admin(self) -> bool:
        return self.has_role(Role.admin)

    def can_ingest(self, app: App) -> bool:
        if self.token is not None and self.token.kind == TokenKind.app_ingest:
            return self.token.app_id == app.id and "sbom:write" in self.scopes
        if self.has_role(Role.analyst):
            return True
        if self.has_role(Role.developer) and self.user is not None:
            return any(a.id == app.id for a in self.user.apps)
        return False


def client_ip(request: Request) -> str | None:
    # uvicorn's --proxy-headers rewrites this from X-Forwarded-For only when the
    # connection comes from Stile (--forwarded-allow-ips), so it is safe to trust here.
    return request.client.host if request.client else None


def _from_bearer(request: Request, db: Session) -> Principal | None:
    h = request.headers.get("authorization", "")
    if not h.lower().startswith("bearer "):
        return None
    tok = tokens.lookup(db, h[7:].strip())
    if tok is None:
        raise HTTPException(401, "Invalid, expired or revoked token.", headers={"WWW-Authenticate": "Bearer"})
    actor = f"token:{tok.prefix}({tok.name})"
    p = Principal(actor=actor, user=tok.user, token=tok, scopes=list(tok.scopes or []))
    if tok.kind == TokenKind.service:
        audit.record(db, actor, "api.service_call", request.url.path, client_ip(request),
                     method=request.method)
    db.commit()
    return p


def _from_cookie(request: Request, db: Session) -> Principal | None:
    ws = sessions.lookup(db, request.cookies.get(sessions.COOKIE))
    if ws is None or not ws.mfa_passed:
        return None
    db.commit()
    return Principal(actor=f"user:{ws.user.username}", user=ws.user, web_session=ws, scopes=["user"])


def optional_principal(request: Request, db: Session = Depends(get_db)) -> Principal | None:
    return _from_bearer(request, db) or _from_cookie(request, db)


def principal(p: Principal | None = Depends(optional_principal)) -> Principal:
    if p is None:
        raise HTTPException(401, "Sign in or send a bearer token.", headers={"WWW-Authenticate": "Bearer"})
    return p


def check_csrf(request: Request, p: Principal, form_token: str | None = None) -> None:
    """Cookie-authenticated writes must carry the session's CSRF token.
    Bearer-token calls are not exposed to CSRF and skip this."""
    if p.web_session is None:
        return
    sent = form_token or request.headers.get("x-csrf-token") or ""
    if not hmac.compare_digest(sent, p.web_session.csrf_token):
        raise HTTPException(403, "Missing or stale form token. Reload the page and try again.")


def reader(p: Principal = Depends(principal)) -> Principal:
    if not p.can_read:
        raise HTTPException(403, "This token can't read findings.")
    return p


def analyst(request: Request, p: Principal = Depends(principal)) -> Principal:
    if not p.can_triage:
        raise HTTPException(403, "Analyst role required.")
    return p


def admin(request: Request, p: Principal = Depends(principal)) -> Principal:
    if not p.is_admin:
        raise HTTPException(403, "Admin role required.")
    return p
