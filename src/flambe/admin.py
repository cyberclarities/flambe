"""`flambe-admin`: server-side administration, run inside the web container.

    flambe-admin migrate
    flambe-admin create-user ted --role admin --email ted@example.org
    flambe-admin create-app payroll --name "Payroll API" --source github --owner-team Finance
    flambe-admin create-token --kind app_ingest --app payroll --name "payroll CI"
    flambe-admin sync kev
    flambe-admin rescore
"""

from __future__ import annotations

import argparse
import getpass
import json
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select

from . import audit, matching
from .auth import passwords, tokens
from .db import session_scope
from .models import ApiToken, App, AppSource, Role, TokenKind, User

ACTOR = "admin-cli"


def _user(s, username: str) -> User:
    u = s.scalars(select(User).where(User.username == username)).first()
    if u is None:
        sys.exit(f"No user {username!r}.")
    return u


def _app(s, slug: str) -> App:
    a = s.scalars(select(App).where(App.slug == slug)).first()
    if a is None:
        sys.exit(f"No app {slug!r}.")
    return a


def cmd_migrate(args) -> None:
    from alembic import command
    from alembic.config import Config

    here = Path(__file__).parent
    cfg = Config(str(here / "alembic.ini"))
    cfg.set_main_option("script_location", str(here / "migrations"))
    command.upgrade(cfg, "head")
    print("Database is at the latest schema.")


def cmd_create_user(args) -> None:
    if args.password_stdin:
        pw = sys.stdin.readline().rstrip("\n")
        generated = False
    elif sys.stdin.isatty():
        pw = getpass.getpass("Password (blank to generate one): ")
        generated = not pw
    else:
        pw, generated = "", True
    if generated:
        pw = secrets.token_urlsafe(18)
    try:
        passwords.check_strength(pw)
    except passwords.WeakPassword as e:
        sys.exit(str(e))
    with session_scope() as s:
        if s.scalars(select(User).where(User.username == args.username)).first():
            sys.exit(f"User {args.username!r} already exists.")
        u = User(username=args.username, email=args.email, display_name=args.display_name,
                 role=Role(args.role), password_hash=passwords.hash_password(pw),
                 is_break_glass=args.break_glass)
        s.add(u)
        audit.record(s, ACTOR, "user.created", f"user:{args.username}", role=args.role)
    print(f"Created {args.username} ({args.role}). They set up MFA at first sign-in.")
    if generated:
        print(f"Temporary password (shown once): {pw}")


def cmd_set_role(args) -> None:
    with session_scope() as s:
        u = _user(s, args.username)
        old = u.role.value
        u.role = Role(args.role)
        audit.record(s, ACTOR, "user.role", f"user:{u.username}", old=old, new=args.role)
    print(f"{args.username}: {old} -> {args.role}")


def cmd_reset_mfa(args) -> None:
    with session_scope() as s:
        u = _user(s, args.username)
        u.totp_secret, u.totp_enrolled, u.totp_last_step = None, False, None
        audit.record(s, ACTOR, "mfa.reset", f"user:{u.username}")
    print(f"{args.username} will enrol a new authenticator at next sign-in.")


def cmd_reset_password(args) -> None:
    pw = secrets.token_urlsafe(18)
    with session_scope() as s:
        u = _user(s, args.username)
        u.password_hash = passwords.hash_password(pw)
        u.failed_logins, u.locked_until = 0, None
        audit.record(s, ACTOR, "password.reset", f"user:{u.username}")
    print(f"Temporary password for {args.username} (shown once): {pw}")


def cmd_unlock(args) -> None:
    with session_scope() as s:
        u = _user(s, args.username)
        u.failed_logins, u.locked_until = 0, None
        audit.record(s, ACTOR, "user.unlocked", f"user:{u.username}")
    print(f"Unlocked {args.username}.")


def cmd_disable(args) -> None:
    with session_scope() as s:
        u = _user(s, args.username)
        u.is_active = False
        audit.record(s, ACTOR, "user.disabled", f"user:{u.username}")
    print(f"Disabled {args.username}; their sessions and tokens stop working.")


def cmd_create_app(args) -> None:
    src = AppSource(args.source)
    with session_scope() as s:
        if s.scalars(select(App).where(App.slug == args.slug)).first():
            sys.exit(f"App {args.slug!r} already exists.")
        s.add(App(slug=args.slug, name=args.name or args.slug, source=src, owner_team=args.owner_team,
                  owner_email=args.owner_email, criticality=args.criticality,
                  internet_facing=args.internet_facing,
                  expected_refresh_days=args.refresh_days or (180 if src == AppSource.vendor else 7)))
        audit.record(s, ACTOR, "app.created", f"app:{args.slug}")
    print(f"Created app {args.slug}.")


def cmd_add_developer(args) -> None:
    with session_scope() as s:
        a, u = _app(s, args.slug), _user(s, args.username)
        if u not in a.developers:
            a.developers.append(u)
        audit.record(s, ACTOR, "app.developer_added", f"app:{a.slug}", user=u.username)
    print(f"{args.username} can now upload SBOMs for {args.slug}.")


def cmd_create_token(args) -> None:
    kind = TokenKind(args.kind)
    with session_scope() as s:
        app_id = _app(s, args.app).id if args.app else None
        user_id = _user(s, args.user).id if args.user else None
        tok, plain = tokens.create(s, kind, args.name, user_id=user_id, app_id=app_id,
                                   scopes=args.scope or None, days=args.days)
        audit.record(s, ACTOR, "token.created", f"token:{tok.prefix}", kind=kind.value,
                     app=args.app, user=args.user, scopes=tok.scopes)
        expires = tok.expires_at
    print(f"Token (shown once, store it in a secret store): {plain}")
    print(f"Expires {expires:%Y-%m-%d}.")


def cmd_list_tokens(args) -> None:
    with session_scope() as s:
        for t in s.scalars(select(ApiToken).order_by(ApiToken.created_at)):
            state = "revoked" if t.revoked_at else ("expired" if t.expires_at <= datetime.now(timezone.utc) else "active")
            who = t.app.slug if t.app else (t.user.username if t.user else "-")
            print(f"{t.prefix}  {t.kind.value:10} {state:8} {who:20} {t.name}  expires {t.expires_at:%Y-%m-%d}")


def cmd_revoke_token(args) -> None:
    with session_scope() as s:
        t = s.scalars(select(ApiToken).where(ApiToken.prefix == args.prefix)).first()
        if t is None:
            sys.exit("No token with that prefix.")
        tokens.revoke(s, t)
        audit.record(s, ACTOR, "token.revoked", f"token:{t.prefix}")
    print(f"Revoked {args.prefix}.")


def cmd_sync(args) -> None:
    from .feeds import epss, kev, osv

    with session_scope() as s:
        if args.feed in ("kev", "all"):
            print(json.dumps(kev.sync(s)))
        if args.feed in ("epss", "all"):
            print(json.dumps(epss.sync(s)))
        if args.feed in ("osv", "all"):
            if args.ecosystem:
                print(json.dumps(osv.load_ecosystem(s, args.ecosystem)))
            else:
                print(json.dumps(osv.sync_all(s)))


def cmd_rematch(args) -> None:
    with session_scope() as s:
        apps = [_app(s, args.app)] if args.app else list(s.scalars(select(App)))
        for a in apps:
            r = matching.match_app(s, a, actor=ACTOR)
            print(f"{a.slug}: {r.as_dict()}")


def cmd_rescore(args) -> None:
    """Backfill CVSS base scores for advisories stored before Flambe computed them,
    then re-rank open and accepted findings. Safe to run more than once."""
    from .feeds.osv import _cvss_vector, cvss_base_score
    from .models import Vulnerability

    with session_scope() as s:
        updated = 0
        for v in s.scalars(select(Vulnerability)).yield_per(2000):
            vector = _cvss_vector(v.severity or []) or v.cvss_vector
            score = cvss_base_score(vector)
            if (vector, score) != (v.cvss_vector, v.cvss_score):
                v.cvss_vector, v.cvss_score = vector, score
                updated += 1
        s.flush()
        reranked = matching.rerank_open(s)
        audit.record(s, ACTOR, "findings.rescored", None, advisories=updated, reranked=reranked)
    print(json.dumps({"advisories_updated": updated, "findings_reranked": reranked}))


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="flambe-admin", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("migrate", help="apply database migrations").set_defaults(fn=cmd_migrate)

    p = sub.add_parser("create-user")
    p.add_argument("username")
    p.add_argument("--role", choices=[r.value for r in Role], default="viewer")
    p.add_argument("--email")
    p.add_argument("--display-name")
    p.add_argument("--password-stdin", action="store_true")
    p.add_argument("--break-glass", action="store_true", help="stays enabled when SSO turns local accounts off")
    p.set_defaults(fn=cmd_create_user)

    p = sub.add_parser("set-role"); p.add_argument("username"); p.add_argument("role", choices=[r.value for r in Role]); p.set_defaults(fn=cmd_set_role)
    p = sub.add_parser("reset-mfa"); p.add_argument("username"); p.set_defaults(fn=cmd_reset_mfa)
    p = sub.add_parser("reset-password"); p.add_argument("username"); p.set_defaults(fn=cmd_reset_password)
    p = sub.add_parser("unlock"); p.add_argument("username"); p.set_defaults(fn=cmd_unlock)
    p = sub.add_parser("disable-user"); p.add_argument("username"); p.set_defaults(fn=cmd_disable)

    p = sub.add_parser("create-app")
    p.add_argument("slug")
    p.add_argument("--name")
    p.add_argument("--source", choices=[s.value for s in AppSource], required=True)
    p.add_argument("--owner-team")
    p.add_argument("--owner-email")
    p.add_argument("--criticality", type=int, choices=[1, 2, 3, 4], default=3)
    p.add_argument("--internet-facing", action="store_true")
    p.add_argument("--refresh-days", type=int)
    p.set_defaults(fn=cmd_create_app)

    p = sub.add_parser("add-developer"); p.add_argument("slug"); p.add_argument("username"); p.set_defaults(fn=cmd_add_developer)

    p = sub.add_parser("create-token")
    p.add_argument("--kind", choices=[k.value for k in TokenKind], required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--app", help="for app_ingest tokens")
    p.add_argument("--user", help="for personal tokens")
    p.add_argument("--scope", action="append", help="override scopes (repeatable)")
    p.add_argument("--days", type=int)
    p.set_defaults(fn=cmd_create_token)

    sub.add_parser("list-tokens").set_defaults(fn=cmd_list_tokens)
    p = sub.add_parser("revoke-token"); p.add_argument("prefix"); p.set_defaults(fn=cmd_revoke_token)

    p = sub.add_parser("sync", help="pull a feed now instead of waiting for the worker")
    p.add_argument("feed", choices=["kev", "epss", "osv", "all"])
    p.add_argument("--ecosystem", help="force a full OSV load of one ecosystem, e.g. PyPI")
    p.set_defaults(fn=cmd_sync)

    p = sub.add_parser("rematch"); p.add_argument("--app"); p.set_defaults(fn=cmd_rematch)

    sub.add_parser("rescore", help="compute CVSS scores for stored advisories and re-rank findings"
                   ).set_defaults(fn=cmd_rescore)

    args = ap.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
