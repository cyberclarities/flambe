"""Server-rendered web UI for the infosec team: sign-in with required MFA, Queue,
Apps, App, Finding and Package search. Plain HTML forms; no single-page app to patch."""

from __future__ import annotations

import re
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import __version__, audit, dashboard, queries, triage
from ..auth import passwords, sessions, totp
from ..auth.providers import SignInError, get_provider
from ..config import get_settings
from ..db import get_db
from ..ingest import IngestError, ingest
from ..models import App, AppSource, Finding, FindingStatus, SbomDocument, User
from .deps import Principal, check_csrf, client_ip, optional_principal

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
router = APIRouter(include_in_schema=False)


class LoginRequired(Exception):
    pass


def tab_title(page: str | None = None, detail: str | None = None, count: int = 0, label: str = "KEV") -> str:
    """`[(count) ]Flambe · Page[ · Detail]`. Count first, because browsers cut titles
    from the right; never `(0 KEV)`. See flambe-icons/final/README.md."""
    parts = ["Flambe"]
    if page:
        parts.append(page)
    if detail:
        parts.append(detail)
    title = " · ".join(parts)
    return f"({count} {label}) {title}" if count else title


def _fmt_dt(v: datetime | None) -> str:
    if v is None:
        return ""
    return v.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _days_ago(v: datetime | None) -> int | None:
    if v is None:
        return None
    return (datetime.now(timezone.utc) - v).days


TEMPLATES.env.filters["dt"] = _fmt_dt
TEMPLATES.env.globals["days_ago"] = _days_ago


def render(request: Request, name: str, ctx: dict, status_code: int = 200, p: Principal | None = None) -> HTMLResponse:
    ctx = {"request": request, "me": p, "csrf": p.web_session.csrf_token if p and p.web_session else "", **ctx}
    resp = TEMPLATES.TemplateResponse(request, name, ctx, status_code=status_code)
    resp.headers["Cache-Control"] = "no-store"
    return resp


def web_user(p: Principal | None = Depends(optional_principal)) -> Principal:
    if p is None or p.web_session is None:
        raise LoginRequired()
    return p


def _set_cookie(resp: Response, token: str) -> None:
    st = get_settings()
    resp.set_cookie(sessions.COOKIE, token, httponly=True, secure=st.cookie_secure, samesite="lax",
                    max_age=st.session_hours * 3600, path="/")


def _pending(request: Request, db: Session):
    """A session that passed the password step but not MFA yet."""
    ws = sessions.lookup(db, request.cookies.get(sessions.COOKIE))
    if ws is None or ws.mfa_passed:
        return None
    return ws


# ------------------------------------------------------------------ sign-in


@router.get("/login")
def login_form(request: Request):
    return render(request, "login.html", {"title": tab_title(), "error": None,
                                          "sso": not get_provider().password_sign_in_enabled()})


@router.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    ip = client_ip(request)
    try:
        user = get_provider().authenticate(db, username, password)
    except SignInError as e:
        audit.record(db, f"user:{username[:100]}", "signin.failed", None, ip)
        db.commit()
        return render(request, "login.html", {"title": tab_title(), "error": str(e), "sso": False}, 401)
    ws, token = sessions.create(db, user, ip)
    audit.record(db, f"user:{user.username}", "signin.password_ok", None, ip)
    db.commit()
    resp = RedirectResponse("/mfa" if user.totp_enrolled else "/mfa/enroll", 303)
    _set_cookie(resp, token)
    return resp


@router.get("/mfa/enroll")
def mfa_enroll_form(request: Request, db: Session = Depends(get_db)):
    ws = _pending(request, db)
    if ws is None:
        return RedirectResponse("/login", 303)
    user = ws.user
    if user.totp_enrolled:
        return RedirectResponse("/mfa", 303)
    if not user.totp_secret:
        user.totp_secret = totp.new_secret()
    db.commit()
    uri = totp.provisioning_uri(user.totp_secret, user.username, get_settings().totp_issuer)
    return render(request, "mfa_enroll.html", {"title": tab_title(), "qr": totp.qr_svg(uri),
                                               "secret": user.totp_secret, "error": None,
                                               "pending_csrf": ws.csrf_token})


def _complete_mfa(request: Request, db: Session, ws, code: str, enrolling: bool):
    user: User = ws.user
    step = totp.verify(user.totp_secret or "", code, user.totp_last_step)
    ip = client_ip(request)
    if step is None:
        user.failed_logins += 1
        st = get_settings()
        if user.failed_logins >= st.lockout_threshold:
            from datetime import timedelta

            user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=st.lockout_minutes)
            user.failed_logins = 0
            sessions.destroy(db, ws)
        audit.record(db, f"user:{user.username}", "signin.mfa_failed", None, ip)
        db.commit()
        return None
    user.totp_last_step = step
    user.failed_logins = 0
    if enrolling:
        user.totp_enrolled = True
        audit.record(db, f"user:{user.username}", "mfa.enrolled", None, ip)
    ws.mfa_passed = True
    token = sessions.rotate(db, ws)
    user.last_login_at = datetime.now(timezone.utc)
    audit.record(db, f"user:{user.username}", "signin.ok", None, ip)
    db.commit()
    resp = RedirectResponse("/", 303)
    _set_cookie(resp, token)
    return resp


@router.post("/mfa/enroll")
def mfa_enroll(request: Request, code: str = Form(...), csrf: str = Form(""), db: Session = Depends(get_db)):
    ws = _pending(request, db)
    if ws is None or ws.user.totp_enrolled:
        return RedirectResponse("/login", 303)
    if csrf != ws.csrf_token:
        return RedirectResponse("/mfa/enroll", 303)
    resp = _complete_mfa(request, db, ws, code, enrolling=True)
    if resp is None:
        ws2 = _pending(request, db)
        if ws2 is None:
            return RedirectResponse("/login", 303)
        uri = totp.provisioning_uri(ws2.user.totp_secret, ws2.user.username, get_settings().totp_issuer)
        return render(request, "mfa_enroll.html", {"title": tab_title(), "qr": totp.qr_svg(uri),
                                                   "secret": ws2.user.totp_secret, "pending_csrf": ws2.csrf_token,
                                                   "error": "That code didn't match. Check the clock on your phone and try the next code."}, 401)
    return resp


@router.get("/mfa")
def mfa_form(request: Request, db: Session = Depends(get_db)):
    ws = _pending(request, db)
    if ws is None:
        return RedirectResponse("/login", 303)
    return render(request, "mfa.html", {"title": tab_title(), "error": None, "pending_csrf": ws.csrf_token})


@router.post("/mfa")
def mfa(request: Request, code: str = Form(...), csrf: str = Form(""), db: Session = Depends(get_db)):
    ws = _pending(request, db)
    if ws is None or not ws.user.totp_enrolled:
        return RedirectResponse("/login", 303)
    if csrf != ws.csrf_token:
        return RedirectResponse("/mfa", 303)
    resp = _complete_mfa(request, db, ws, code, enrolling=False)
    if resp is None:
        if _pending(request, db) is None:
            return RedirectResponse("/login", 303)
        return render(request, "mfa.html", {"title": tab_title(), "pending_csrf": ws.csrf_token,
                                            "error": "That code didn't match."}, 401)
    return resp


@router.post("/logout")
def logout(request: Request, csrf: str = Form(""), p: Principal = Depends(web_user), db: Session = Depends(get_db)):
    check_csrf(request, p, csrf)
    audit.record(db, p.actor, "signout", None, client_ip(request))
    sessions.destroy(db, p.web_session)
    db.commit()
    resp = RedirectResponse("/login", 303)
    resp.delete_cookie(sessions.COOKIE, path="/")
    return resp


@router.get("/account")
def account(request: Request, p: Principal = Depends(web_user)):
    return render(request, "account.html", {"title": tab_title("Account"), "msg": None, "error": None}, p=p)


@router.post("/account/password")
def change_password(request: Request, current: str = Form(...), new: str = Form(...), confirm: str = Form(...),
                    csrf: str = Form(""), p: Principal = Depends(web_user), db: Session = Depends(get_db)):
    check_csrf(request, p, csrf)
    user = p.user
    err = None
    if not passwords.verify(user.password_hash, current):
        err = "Your current password didn't match."
    elif new != confirm:
        err = "The two new passwords don't match."
    else:
        try:
            passwords.check_strength(new)
        except passwords.WeakPassword as e:
            err = str(e)
    if err:
        return render(request, "account.html", {"title": tab_title("Account"), "msg": None, "error": err}, 422, p=p)
    user.password_hash = passwords.hash_password(new)
    audit.record(db, p.actor, "password.changed", f"user:{user.username}", client_ip(request))
    db.commit()
    return render(request, "account.html", {"title": tab_title("Account"), "msg": "Password changed.", "error": None}, p=p)


# ------------------------------------------------------------------ pages


def _int(v: str | None) -> int | None:
    try:
        return int(v) if v not in (None, "") else None
    except ValueError:
        return None


def _every(minutes: int) -> str:
    if minutes % 1440 == 0:
        d = minutes // 1440
        return "daily" if d == 1 else f"every {d} days"
    if minutes % 60 == 0:
        h = minutes // 60
        return "hourly" if h == 1 else f"every {h} hours"
    return f"every {minutes} min"


def _heat(n: int) -> int:
    """Shade step for the age table: 0 for none, then 1..5 on a rough log scale."""
    if n <= 0:
        return 0
    for step, top in enumerate((2, 5, 15, 40), start=1):
        if n <= top:
            return step
    return 5


TEMPLATES.env.globals["every"] = _every
TEMPLATES.env.globals["heat"] = _heat
TEMPLATES.env.globals["version"] = __version__


@router.get("/")
def dashboard_page(request: Request, p: Principal = Depends(web_user), db: Session = Depends(get_db)):
    # The Queue used to live here; keep old filtered links working.
    if request.query_params:
        return RedirectResponse(f"/queue?{request.url.query}", status_code=303)
    d = dashboard.build(db)
    return render(request, "dashboard.html", {
        "title": tab_title("Dashboard", count=d.kev_open), "d": d, "bands": dashboard.AGE_BANDS,
        "t": dashboard.trend_svg_points(d.trend), "now": datetime.now(timezone.utc),
    }, p=p)


@router.get("/queue")
def queue(request: Request, app: str | None = None, owner: str | None = None, kev: str | None = None,
          min_priority: str | None = None, priority: str | None = None, status: str = "open",
          q: str | None = None, min_age: str | None = None, max_age: str | None = None, page: int = 1,
          p: Principal = Depends(web_user), db: Session = Depends(get_db)):
    if status not in ("open", "risk_accepted", "false_positive", "closed", "all"):
        status = "open"
    per = 100
    page = max(page, 1)
    f = queries.FindingFilter(app=app or None, owner=owner or None, kev=True if kev == "1" else None,
                              min_priority=_int(min_priority), priority=_int(priority), status=status,
                              q=q or None, min_age_days=_int(min_age), max_age_days=_int(max_age),
                              limit=per, offset=(page - 1) * per)
    rows, total = queries.list_findings(db, f)
    kev_count = queries.kev_open_count(db)
    apps = list(db.scalars(select(App).order_by(App.name)))
    keep = {k: v for k, v in request.query_params.items() if k != "page" and v}
    return render(request, "queue.html", {
        "qs": urlencode(keep),
        "title": tab_title("Queue", count=kev_count), "rows": rows, "total": total, "f": f,
        "kev_only": kev == "1", "apps": apps, "page": page, "pages": max(1, -(-total // per)),
        "kev_count": kev_count,
    }, p=p)


@router.get("/apps")
def apps_page(request: Request, p: Principal = Depends(web_user), db: Session = Depends(get_db),
              error: str | None = None, form: dict | None = None, status_code: int = 200):
    summaries = queries.app_summaries(db)
    kev_total = sum(s["kev"] for s in summaries)
    return render(request, "apps.html", {"title": tab_title("Apps", count=kev_total), "summaries": summaries,
                                         "sources": [s.value for s in AppSource], "error": error,
                                         "form": form or {}}, status_code, p=p)


SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{0,99}$")


@router.post("/apps")
async def app_create(request: Request, slug: str = Form(""), name: str = Form(""), source: str = Form(""),
                     owner_team: str = Form(""), owner_email: str = Form(""), criticality: str = Form("3"),
                     internet_facing: str = Form(""), csrf: str = Form(""), file: UploadFile | None = None,
                     p: Principal = Depends(web_user), db: Session = Depends(get_db)):
    """Admins add an app from the Apps screen, optionally with its first SBOM in the same step."""
    check_csrf(request, p, csrf)
    if not p.is_admin:
        return render(request, "error.html", {"title": tab_title(), "message": "Only admins can add apps."}, 403, p=p)
    # Forgive capitals, stray spaces and underscores; anything else gets a plain message.
    slug = re.sub(r"[\s_]+", "-", slug.strip().lower()).strip("-")
    form = {"slug": slug, "name": name.strip(), "source": source, "owner_team": owner_team.strip(),
            "owner_email": owner_email.strip(), "criticality": criticality, "internet_facing": bool(internet_facing)}
    crit = _int(criticality)
    if not SLUG_RE.match(slug):
        error = ("The short name can use only lowercase letters, digits and hyphens, and must start with a "
                 "letter or digit, like payroll-api. It's used in links and on the command line.")
    elif source not in {s.value for s in AppSource}:
        error = "Pick where the app's SBOMs come from."
    elif crit not in (1, 2, 3, 4):
        error = "Criticality must be 1 to 4."
    elif db.scalars(select(App).where(App.slug == slug)).first():
        error = f"An app called {slug} already exists."
    else:
        error = None
    if error:
        return apps_page(request, p, db, error=error, form=form, status_code=422)
    src = AppSource(source)
    app = App(slug=slug, name=form["name"] or slug, source=src, owner_team=form["owner_team"] or None,
              owner_email=form["owner_email"] or None, criticality=crit, internet_facing=form["internet_facing"],
              expected_refresh_days=180 if src == AppSource.vendor else 7)
    db.add(app)
    audit.record(db, p.actor, "app.created", f"app:{slug}", client_ip(request))
    db.commit()
    if file is None or not file.filename:
        return RedirectResponse(f"/apps/{slug}", 303)
    limit = get_settings().max_sbom_mb * 1024 * 1024
    data = await file.read(limit + 1)
    try:
        result = ingest(db, app, data, uploaded_by=p.actor, source_ip=client_ip(request))
    except IngestError as e:
        return _app_page(request, db, p, slug, error=f"The app was added. {e}", status_code=e.status_code)
    return _app_page(request, db, p, slug, notice=result.as_dict())


def _app_page(request: Request, db: Session, p: Principal, slug: str, error: str | None = None,
              notice: dict | None = None, status_code: int = 200):
    app = db.scalars(select(App).where(App.slug == slug)).first()
    if app is None:
        return render(request, "error.html", {"title": tab_title(), "message": f"No app called {slug}."}, 404, p=p)
    rows, total = queries.list_findings(db, queries.FindingFilter(app=slug, status="open", limit=500))
    accepted, _ = queries.list_findings(db, queries.FindingFilter(app=slug, status="risk_accepted", limit=500))
    docs = list(db.scalars(select(SbomDocument).where(SbomDocument.app_id == app.id)
                           .order_by(SbomDocument.received_at.desc()).limit(50)))
    kev_count = sum(1 for r in rows if r.kev)
    return render(request, "app.html", {
        "title": tab_title(app.slug, count=kev_count), "app": app, "rows": rows, "total": total,
        "accepted": accepted, "docs": docs, "can_upload": p.can_ingest(app), "error": error, "notice": notice,
    }, status_code, p=p)


@router.get("/apps/{slug}")
def app_page(slug: str, request: Request, p: Principal = Depends(web_user), db: Session = Depends(get_db)):
    return _app_page(request, db, p, slug)


@router.post("/apps/{slug}/upload")
async def app_upload(slug: str, request: Request, file: UploadFile, csrf: str = Form(""),
                     p: Principal = Depends(web_user), db: Session = Depends(get_db)):
    check_csrf(request, p, csrf)
    app = db.scalars(select(App).where(App.slug == slug)).first()
    if app is None or not p.can_ingest(app):
        return render(request, "error.html", {"title": tab_title(), "message": "You can't upload SBOMs for that app."}, 403, p=p)
    limit = get_settings().max_sbom_mb * 1024 * 1024
    data = await file.read(limit + 1)
    try:
        result = ingest(db, app, data, uploaded_by=p.actor, source_ip=client_ip(request))
    except IngestError as e:
        return _app_page(request, db, p, slug, error=str(e), status_code=e.status_code)
    return _app_page(request, db, p, slug, notice=result.as_dict())


@router.get("/findings/{fid}")
def finding_page(fid: int, request: Request, p: Principal = Depends(web_user), db: Session = Depends(get_db),
                 error: str | None = None):
    f = db.get(Finding, fid)
    if f is None:
        return render(request, "error.html", {"title": tab_title(), "message": "No such finding."}, 404, p=p)
    detail = f.vulnerability_id or f.package_name
    return render(request, "finding.html", {
        "title": tab_title(f.app.slug, detail), "f": f, "error": error,
        "today": date.today().isoformat(),
    }, p=p)


@router.post("/findings/{fid}/status")
def finding_status(fid: int, request: Request, status: str = Form(...), reason: str = Form(""),
                   accepted_until: str = Form(""), csrf: str = Form(""),
                   p: Principal = Depends(web_user), db: Session = Depends(get_db)):
    check_csrf(request, p, csrf)
    f = db.get(Finding, fid)
    if f is None or not p.can_triage:
        return render(request, "error.html", {"title": tab_title(), "message": "Analyst role required."}, 403, p=p)
    try:
        until = date.fromisoformat(accepted_until) if accepted_until else None
        triage.set_status(db, f, FindingStatus(status), p.actor, reason, until, client_ip(request))
    except (triage.TriageError, ValueError) as e:
        return finding_page(fid, request, p, db, error=str(e))
    return RedirectResponse(f"/findings/{fid}", 303)


@router.post("/findings/{fid}/note")
def finding_note(fid: int, request: Request, note: str = Form(""), csrf: str = Form(""),
                 p: Principal = Depends(web_user), db: Session = Depends(get_db)):
    check_csrf(request, p, csrf)
    f = db.get(Finding, fid)
    if f is None or not p.can_triage:
        return render(request, "error.html", {"title": tab_title(), "message": "Analyst role required."}, 403, p=p)
    try:
        triage.add_note(db, f, p.actor, note, client_ip(request))
    except triage.TriageError as e:
        return finding_page(fid, request, p, db, error=str(e))
    return RedirectResponse(f"/findings/{fid}", 303)


@router.get("/search")
def search_page(request: Request, q: str = "", p: Principal = Depends(web_user), db: Session = Depends(get_db)):
    r = queries.search(db, q) if len(q.strip()) >= 2 else None
    detail = q.strip()[:80] if q.strip() else None
    kev_hits = sum(1 for h in (r.hits if r else []) for f in h.findings if f.kev)
    page = None if (r and r.kind == "vulnerability") else "Search"
    title = tab_title(page, detail, count=kev_hits) if page else tab_title(detail, count=kev_hits)
    return render(request, "search.html", {"title": title, "q": q, "r": r}, p=p)
