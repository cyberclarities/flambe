"""Admin pages behind the sidebar's Admin group. Mostly read-only: accounts and tokens
are still created and changed with `flambe-admin`, so a stolen browser session can't
mint a token or an admin. The two writes here, running a feed now and changing a
priority threshold, are admin-only, CSRF-checked and audited. So is "Back up now",
which only queues a job: the backup service runs pg_dump, and web never sees the files."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from .. import audit, dashboard, jobs, matching, ranking
from ..config import get_settings
from ..db import get_db
from ..models import ApiToken, AuditLog, FeedState, Job, Setting, User
from .deps import Principal, check_csrf, client_ip
from .ui import render, tab_title, web_user

router = APIRouter(prefix="/admin", include_in_schema=False)

THRESHOLDS = {
    "p1_epss_percentile": ("P1: EPSS percentile on an internet-facing app", 0.5, 1.0, "percent"),
    "p2_cvss": ("P2: CVSS base score, when a fixed version exists", 0.0, 10.0, "score"),
    "p2_epss_percentile": ("P2: EPSS percentile on any app", 0.5, 1.0, "percent"),
}


def _admin_only(request: Request, p: Principal):
    if not p.is_admin:
        return render(request, "error.html", {"title": tab_title(), "message": "Admin role required."}, 403, p=p)
    return None


@router.get("/users")
def users(request: Request, p: Principal = Depends(web_user), db: Session = Depends(get_db)):
    if (r := _admin_only(request, p)):
        return r
    rows = list(db.scalars(select(User).options(joinedload(User.apps)).order_by(User.username)).unique())
    now = datetime.now(timezone.utc)
    return render(request, "admin_users.html", {"title": tab_title("Users"), "users": rows, "now": now}, p=p)


@router.get("/tokens")
def tokens(request: Request, p: Principal = Depends(web_user), db: Session = Depends(get_db)):
    if (r := _admin_only(request, p)):
        return r
    rows = list(db.scalars(select(ApiToken).options(joinedload(ApiToken.user), joinedload(ApiToken.app))
                           .order_by(ApiToken.revoked_at.is_not(None), ApiToken.expires_at)))
    now = datetime.now(timezone.utc)
    return render(request, "admin_tokens.html", {"title": tab_title("API tokens"), "tokens": rows, "now": now,
                                                 "soon": now + timedelta(days=30)}, p=p)


@router.get("/feeds")
def feeds(request: Request, p: Principal = Depends(web_user), db: Session = Depends(get_db),
          queued: str | None = None):
    if (r := _admin_only(request, p)):
        return r
    label = dict((k, lab) for k, lab, _ in dashboard.FEEDS).get(queued or "")
    notice = f"{label} is queued. The worker picks it up within a few seconds; reload to see it finish." if label else None
    recent = list(db.scalars(select(Job).order_by(Job.id.desc()).limit(40)))
    states = list(db.scalars(select(FeedState).order_by(FeedState.key)))
    return render(request, "admin_feeds.html", {"title": tab_title("Feeds & jobs"),
                                                "feeds": dashboard.feed_status(db), "jobs": recent,
                                                "states": states, "notice": notice}, p=p)


@router.post("/feeds/run")
def feeds_run(request: Request, kind: str = Form(...), csrf: str = Form(""),
              p: Principal = Depends(web_user), db: Session = Depends(get_db)):
    check_csrf(request, p, csrf)
    if (r := _admin_only(request, p)):
        return r
    if kind not in {k for k, _, _ in dashboard.FEEDS}:
        return render(request, "error.html", {"title": tab_title(), "message": "Unknown feed."}, 400, p=p)
    jobs.enqueue(db, kind)
    audit.record(db, p.actor, "feed.run_requested", kind, client_ip(request))
    db.commit()
    return RedirectResponse("/admin/feeds?queued=" + kind, 303)


BACKUP_STALL = timedelta(minutes=2)
BACKUP_OVERDUE = timedelta(hours=36)


def _size(n: int | None) -> str:
    if not n:
        return ""
    for unit in ("bytes", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,.0f} {unit}" if unit == "bytes" else f"{n:,.1f} {unit}"
        n /= 1024
    return ""


@router.get("/backups")
def backups(request: Request, p: Principal = Depends(web_user), db: Session = Depends(get_db),
            queued: str | None = None):
    if (r := _admin_only(request, p)):
        return r
    now = datetime.now(timezone.utc)
    rows = list(db.scalars(select(Job).where(Job.kind == "db_backup").order_by(Job.id.desc()).limit(50)))
    last_ok = db.scalar(select(func.max(Job.finished_at)).where(Job.kind == "db_backup", Job.status == "done"))
    stalled = any(j.status == "queued" and j.created_at and now - j.created_at > BACKUP_STALL for j in rows)
    pending = any(j.status in ("queued", "running") for j in rows)
    warnings = []
    if stalled:
        warnings.append("A backup has been queued for more than two minutes. Is the backup service running? "
                        "On the server: docker compose ps backup, then docker compose logs backup.")
    if last_ok is None:
        warnings.append("No backup has finished yet.")
    elif now - last_ok > BACKUP_OVERDUE:
        warnings.append(f"The last good backup finished {last_ok:%Y-%m-%d %H:%M} UTC, more than 36 hours ago.")
    st = get_settings()
    return render(request, "admin_backups.html", {
        "title": tab_title("Backups"), "jobs": rows, "last_ok": last_ok, "pending": pending,
        "warnings": warnings, "size": _size, "hour": st.backup_hour, "keep_days": st.backup_keep_days,
        "notice": "Backup queued. It usually finishes within a minute; reload to see it." if queued else None,
    }, p=p)


@router.post("/backups/run")
def backups_run(request: Request, csrf: str = Form(""), p: Principal = Depends(web_user),
                db: Session = Depends(get_db)):
    check_csrf(request, p, csrf)
    if (r := _admin_only(request, p)):
        return r
    job = jobs.enqueue(db, "db_backup", {"trigger": "manual", "by": p.user.username if p.user else p.actor})
    audit.record(db, p.actor, "backup.requested", f"job {job.id}", client_ip(request))
    db.commit()
    return RedirectResponse("/admin/backups?queued=1", 303)


@router.get("/settings")
def settings_page(request: Request, p: Principal = Depends(web_user), db: Session = Depends(get_db),
                  error: str | None = None, notice: str | None = None):
    if (r := _admin_only(request, p)):
        return r
    current = ranking.load_thresholds(db)
    stored = {s.key: s for s in db.scalars(select(Setting).where(Setting.key.in_(THRESHOLDS)))}
    rows = [{"key": k, "label": lab, "value": current[k], "default": ranking.DEFAULTS[k], "kind": kind,
             "lo": lo, "hi": hi, "updated": stored[k].updated_at if k in stored else None}
            for k, (lab, lo, hi, kind) in THRESHOLDS.items()]
    return render(request, "admin_settings.html", {"title": tab_title("Priority settings"), "rows": rows,
                                                   "error": error, "notice": notice}, p=p)


@router.post("/settings")
async def settings_save(request: Request, p: Principal = Depends(web_user), db: Session = Depends(get_db)):
    form = await request.form()
    check_csrf(request, p, str(form.get("csrf", "")))
    if (r := _admin_only(request, p)):
        return r
    current = ranking.load_thresholds(db)
    changes: dict[str, tuple[float, float]] = {}
    for key, (label, lo, hi, kind) in THRESHOLDS.items():
        raw = str(form.get(key, "")).strip()
        try:
            v = float(raw)
        except ValueError:
            return settings_page(request, p, db, error=f"{label}: enter a number.")
        if kind == "percent":
            v = v / 100
        if not (lo <= v <= hi):
            shown = (f"{lo * 100:g}% and {hi * 100:g}%" if kind == "percent" else f"{lo:g} and {hi:g}")
            return settings_page(request, p, db, error=f"{label}: must be between {shown}.")
        if abs(v - current[key]) > 1e-9:
            changes[key] = (current[key], v)
    reason = str(form.get("reason", "")).strip()
    if not changes:
        return settings_page(request, p, db, notice="Nothing changed.")
    if not reason:
        return settings_page(request, p, db, error="Give a reason; it goes in the audit log, and the owners will ask.")
    for key, (_, new) in changes.items():
        row = db.get(Setting, key)
        if row is None:
            db.add(Setting(key=key, value=new))
        else:
            row.value = new
    db.flush()
    moved = matching.rerank_open(db)
    audit.record(db, p.actor, "settings.thresholds", None, client_ip(request), reason=reason,
                 changes={k: {"old": o, "new": n} for k, (o, n) in changes.items()}, reranked=moved)
    db.commit()
    return settings_page(request, p, db,
                         notice=f"Saved. {moved} finding{'s' if moved != 1 else ''} changed priority.")


@router.get("/audit")
def audit_page(request: Request, p: Principal = Depends(web_user), db: Session = Depends(get_db),
               action: str | None = None, actor: str | None = None, q: str | None = None, page: int = 1):
    if (r := _admin_only(request, p)):
        return r
    per, page = 100, max(page, 1)
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action.startswith(action))
    if actor:
        stmt = stmt.where(AuditLog.actor.ilike(f"%{actor}%"))
    if q:
        stmt = stmt.where(AuditLog.target.ilike(f"%{q}%") | AuditLog.source_ip.ilike(f"%{q}%"))
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    rows = list(db.scalars(stmt.order_by(AuditLog.at.desc(), AuditLog.id.desc()).limit(per).offset((page - 1) * per)))
    actions = [a for (a,) in db.execute(select(AuditLog.action).distinct().order_by(AuditLog.action))]
    keep = urlencode({k: v for k, v in (("action", action), ("actor", actor), ("q", q)) if v})
    return render(request, "admin_audit.html", {"title": tab_title("Audit log"), "rows": rows, "total": total,
                                                "actions": actions, "action": action or "", "actor": actor or "",
                                                "q": q or "", "page": page, "pages": max(1, -(-total // per)),
                                                "keep": keep}, p=p)
