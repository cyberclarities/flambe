import re

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from flambe.models import AuditLog, Finding, Role
from flambe.web.ui import tab_title

from .conftest import make_user


@pytest.fixture
def client():
    from flambe.web.app import create_app

    return TestClient(create_app())


def _csrf(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def sign_in(client, username, secret, password="correct horse battery staple", enroll=False):
    r = client.post("/login", data={"username": username, "password": password}, follow_redirects=False)
    assert r.status_code == 303, r.text
    page = client.get(r.headers["location"])
    if enroll:
        secret = re.search(r"<code class=\"mono\">([A-Z2-7]+)</code>", page.text).group(1)
    r = client.post(r.headers["location"], data={"code": pyotp.TOTP(secret).now(), "csrf": _csrf(page.text)},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/", r.text
    return secret


def test_title_pattern():
    assert tab_title("Apps", count=3) == "(3 KEV) Flambe · Apps"
    assert tab_title("Apps") == "Flambe · Apps"
    assert tab_title("payroll-api", count=2) == "(2 KEV) Flambe · payroll-api"
    assert tab_title("CVE-2026-12345") == "Flambe · CVE-2026-12345"
    assert tab_title("SBOMs", count=14, label="stale") == "(14 stale) Flambe · SBOMs"
    assert tab_title() == "Flambe"


def test_icons_and_headers(client):
    for path, ctype in [("/favicon.ico", "image/x-icon"), ("/favicon.svg", "image/svg+xml"),
                        ("/apple-touch-icon.png", "image/png"), ("/site.webmanifest", "application/manifest+json")]:
        r = client.get(path)
        assert r.status_code == 200 and r.headers["content-type"].startswith(ctype)
    r = client.get("/login")
    assert "<title>Flambe</title>" in r.text and 'href="/favicon.svg"' in r.text
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


def test_pages_need_sign_in(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_first_sign_in_forces_mfa_enrolment(client, db):
    u, _ = make_user(db, "newbie", Role.viewer, enrolled=False)
    r = client.post("/login", data={"username": "newbie", "password": "correct horse battery staple"}, follow_redirects=False)
    assert r.headers["location"] == "/mfa/enroll"
    # password alone does not open the app
    assert client.get("/", follow_redirects=False).headers["location"] == "/login"
    page = client.get("/mfa/enroll")
    assert "<svg" in page.text
    r = client.post("/mfa/enroll", data={"code": "000000", "csrf": _csrf(page.text)})
    assert r.status_code == 401
    secret = re.search(r"<code class=\"mono\">([A-Z2-7]+)</code>", page.text).group(1)
    r = client.post("/mfa/enroll", data={"code": pyotp.TOTP(secret).now(), "csrf": _csrf(page.text)}, follow_redirects=False)
    assert r.headers["location"] == "/"
    db.refresh(u)
    assert u.totp_enrolled
    assert client.get("/").status_code == 200
    actions = set(db.scalars(select(AuditLog.action)))
    assert {"signin.password_ok", "mfa.enrolled", "signin.ok", "signin.mfa_failed"} <= actions


def test_bad_password_and_cookie_flags(client, db):
    make_user(db, "ana", Role.analyst)
    r = client.post("/login", data={"username": "ana", "password": "nope nope nope"})
    assert r.status_code == 401 and "match, or the account is locked" in r.text
    r = client.post("/login", data={"username": "ana", "password": "correct horse battery staple"}, follow_redirects=False)
    cookie = r.headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=lax" in cookie


def test_queue_app_search_and_triage(client, db, loaded, app_payroll, sbom_bytes):
    from flambe.ingest import ingest

    ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    _, secret = make_user(db, "ana", Role.analyst)
    sign_in(client, "ana", secret)

    q = client.get("/queue")
    assert "<title>(1 KEV) Flambe · Queue</title>" in q.text
    assert "log4j-core" in q.text and "Payroll API" in q.text
    assert "(1 KEV) Flambe · Apps" in client.get("/apps").text
    page = client.get("/apps/payroll")
    assert "<title>(1 KEV) Flambe · payroll</title>" in page.text and "SBOM versions" in page.text
    s = client.get("/search", params={"q": "CVE-2021-44228"})
    assert "<title>(1 KEV) Flambe · CVE-2021-44228</title>" in s.text and "Payroll API" in s.text

    f = db.scalar(select(Finding).where(Finding.kev.is_(True)))
    fp = client.get(f"/findings/{f.id}")
    assert "On the CISA Known Exploited Vulnerabilities list." in fp.text
    # no CSRF token, no change
    r = client.post(f"/findings/{f.id}/status", data={"status": "false_positive", "reason": "x"})
    assert r.status_code == 403
    r = client.post(f"/findings/{f.id}/status", data={"status": "false_positive", "reason": "test rig only",
                                                      "csrf": _csrf(fp.text)}, follow_redirects=False)
    assert r.status_code == 303
    db.refresh(f)
    assert f.status.value == "false_positive"
    assert "<title>Flambe · Queue</title>" in client.get("/queue").text  # KEV count drops to zero, no "(0 KEV)"


def test_upload_through_ui(client, db, loaded, app_payroll, sbom_bytes):
    _, secret = make_user(db, "ana", Role.analyst)
    sign_in(client, "ana", secret)
    page = client.get("/apps/payroll")
    r = client.post("/apps/payroll/upload", data={"csrf": _csrf(page.text)},
                    files={"file": ("vendor.spdx.json", sbom_bytes, "application/json")})
    assert r.status_code == 200 and "Stored SBOM" in r.text
    r = client.post("/apps/payroll/upload", data={"csrf": _csrf(page.text)},
                    files={"file": ("bad.json", b"{}", "application/json")})
    assert r.status_code == 422 and "was not stored" in r.text


def test_viewer_sees_no_actions(client, db, loaded, app_payroll, sbom_bytes):
    from flambe.ingest import ingest

    ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    _, secret = make_user(db, "vic", Role.viewer)
    sign_in(client, "vic", secret)
    f = db.scalar(select(Finding))
    assert "Accept risk" not in client.get(f"/findings/{f.id}").text
    assert "Upload SPDX" not in client.get("/apps/payroll").text


def test_logout(client, db):
    _, secret = make_user(db, "ana", Role.analyst)
    sign_in(client, "ana", secret)
    page = client.get("/account")
    r = client.post("/logout", data={"csrf": _csrf(page.text)}, follow_redirects=False)
    assert r.headers["location"] == "/login"
    assert client.get("/", follow_redirects=False).status_code == 303


def test_admin_adds_app_with_first_sbom(client, db, loaded, sbom_bytes):
    from flambe.models import App, SbomDocument

    _, secret = make_user(db, "adm", Role.admin)
    sign_in(client, "adm", secret)
    page = client.get("/apps")
    assert "Add an app" in page.text
    r = client.post("/apps", data={"csrf": _csrf(page.text), "slug": "Payroll-API", "name": "Payroll API",
                                   "source": "github", "owner_team": "Finance", "criticality": "2",
                                   "internet_facing": "1"},
                    files={"file": ("payroll.spdx.json", sbom_bytes, "application/json")})
    assert r.status_code == 200 and "Stored SBOM" in r.text, r.text
    app = db.scalar(select(App).where(App.slug == "payroll-api"))
    assert app.name == "Payroll API" and app.internet_facing and app.criticality == 2
    assert app.expected_refresh_days == 7
    assert db.scalar(select(SbomDocument).where(SbomDocument.app_id == app.id)) is not None
    assert "app.created" in set(db.scalars(select(AuditLog.action)))


def test_admin_adds_app_without_sbom_and_errors(client, db):
    from flambe.models import App

    _, secret = make_user(db, "adm", Role.admin)
    sign_in(client, "adm", secret)
    token = _csrf(client.get("/apps").text)
    r = client.post("/apps", data={"csrf": token, "slug": "vendor-x", "source": "vendor"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/apps/vendor-x"
    assert db.scalar(select(App).where(App.slug == "vendor-x")).expected_refresh_days == 180
    r = client.post("/apps", data={"csrf": token, "slug": "vendor-x", "source": "vendor"})
    assert r.status_code == 422 and "already exists" in r.text
    r = client.post("/apps", data={"csrf": token, "slug": "bad slug!", "source": "vendor"})
    assert r.status_code == 422 and "lowercase letters, digits and hyphens" in r.text and 'value="bad-slug!"' in r.text
    # capitals, spaces and underscores are tidied, not rejected
    r = client.post("/apps", data={"csrf": token, "slug": " Fettle ", "source": "github"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/apps/fettle"
    r = client.post("/apps", data={"csrf": token, "slug": "My_App 2", "source": "github"}, follow_redirects=False)
    assert r.headers["location"] == "/apps/my-app-2"
    assert "pattern=" not in client.get("/apps").text
    r = client.post("/apps", data={"slug": "no-csrf", "source": "vendor"})
    assert r.status_code == 403


def test_bad_first_sbom_still_adds_app(client, db):
    from flambe.models import App

    _, secret = make_user(db, "adm", Role.admin)
    sign_in(client, "adm", secret)
    token = _csrf(client.get("/apps").text)
    r = client.post("/apps", data={"csrf": token, "slug": "half", "source": "scanner"},
                    files={"file": ("bad.json", b"{}", "application/json")})
    assert r.status_code == 422 and "The app was added." in r.text
    assert db.scalar(select(App).where(App.slug == "half")) is not None


def test_only_admins_add_apps(client, db):
    from flambe.models import App

    _, secret = make_user(db, "ana", Role.analyst)
    sign_in(client, "ana", secret)
    page = client.get("/apps")
    assert "Add an app" not in page.text
    r = client.post("/apps", data={"csrf": _csrf(client.get("/account").text), "slug": "sneaky", "source": "github"})
    assert r.status_code == 403
    assert db.scalar(select(App).where(App.slug == "sneaky")) is None


def test_dashboard_and_sidebar(client, db, loaded, app_payroll, sbom_bytes):
    from flambe.ingest import ingest

    ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    _, secret = make_user(db, "val", Role.viewer)
    sign_in(client, "val", secret)
    d = client.get("/")
    assert d.status_code == 200
    assert "<title>(1 KEV) Flambe · Dashboard</title>" in d.text
    assert 'id="sidebar"' in d.text and 'href="/queue"' in d.text
    assert "How long findings have been open" in d.text and "On CISA KEV" in d.text
    assert "nav-admin" not in d.text  # viewers get no Admin group
    # old bookmarked Queue links still land on the Queue
    r = client.get("/?kev=1", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/queue?kev=1"
    # the age cells link to a filtered Queue
    q = client.get("/queue?priority=1&min_age=0&max_age=7")
    assert q.status_code == 200 and "P1 only" in q.text
    assert client.get("/queue?min_age=8").text.count('href="/findings/') == 0
    assert client.get("/admin/users").status_code == 403


def test_admin_pages(client, db, loaded, app_payroll, sbom_bytes):
    from flambe.ingest import ingest
    from flambe.models import Job, Setting

    ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    _, secret = make_user(db, "root", Role.admin)
    sign_in(client, "root", secret)
    home = client.get("/")
    assert 'id="nav-admin"' in home.text and "/admin/feeds" in home.text
    for path, text in [("/admin/users", "root"), ("/admin/tokens", "API tokens"), ("/admin/feeds", "OSV advisories"),
                       ("/admin/settings", "Priority settings"), ("/admin/audit", "signin.ok")]:
        r = client.get(path)
        assert r.status_code == 200 and text in r.text, path
    csrf = _csrf(client.get("/admin/feeds").text)
    r = client.post("/admin/feeds/run", data={"kind": "kev_sync", "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert db.scalars(select(Job).where(Job.kind == "kev_sync", Job.status == "queued")).first() is not None
    assert client.post("/admin/feeds/run", data={"kind": "kev_sync", "csrf": "nope"}).status_code == 403
    # thresholds: reason required, range checked, then saved and audited
    page = client.post("/admin/settings", data={"csrf": csrf, "p1_epss_percentile": "95", "p2_cvss": "8",
                                                 "p2_epss_percentile": "90", "reason": ""})
    assert "Give a reason" in page.text
    page = client.post("/admin/settings", data={"csrf": csrf, "p1_epss_percentile": "95", "p2_cvss": "11",
                                                 "p2_epss_percentile": "90", "reason": "x"})
    assert "between 0 and 10" in page.text
    page = client.post("/admin/settings", data={"csrf": csrf, "p1_epss_percentile": "95", "p2_cvss": "8",
                                                 "p2_epss_percentile": "90", "reason": "risk review"})
    assert "Saved." in page.text
    db.expire_all()
    assert float(db.get(Setting, "p2_cvss").value) == 8.0
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "settings.thresholds")).one()
    assert entry.detail["reason"] == "risk review" and entry.detail["changes"]["p2_cvss"]["new"] == 8.0


def test_backups_page(client, db):
    """Admins queue a backup; it is audited, CSRF-checked and not handed to the worker."""
    from flambe import jobs
    from flambe.models import Job

    _, secret = make_user(db, "val2", Role.viewer)
    sign_in(client, "val2", secret)
    assert client.get("/admin/backups").status_code == 403
    client.cookies.clear()

    _, secret = make_user(db, "root2", Role.admin)
    sign_in(client, "root2", secret)
    page = client.get("/admin/backups")
    assert page.status_code == 200 and "Back up now" in page.text and "No backup has finished yet" in page.text
    assert "/admin/backups" in client.get("/").text
    csrf = _csrf(page.text)
    assert client.post("/admin/backups/run", data={"csrf": "nope"}).status_code == 403
    r = client.post("/admin/backups/run", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/backups?queued=1"
    job = db.scalars(select(Job).where(Job.kind == "db_backup")).one()
    assert job.status == "queued" and job.payload == {"trigger": "manual", "by": "root2"}
    assert db.scalars(select(AuditLog).where(AuditLog.action == "backup.requested")).one().actor == "user:root2"
    assert jobs.claim(db) is None  # the backup service runs it, never the worker
    # the button is off while one is pending; a finished one shows its file
    assert "disabled" in client.get("/admin/backups").text
    job.status, job.finished_at = "done", jobs.now()
    job.payload = {**job.payload, "file": "flambe-v0.2.0-20261214T020000Z-manual-1.sql.gz", "bytes": 2_500_000}
    db.commit()
    page = client.get("/admin/backups")
    assert "-manual-1.sql.gz" in page.text and "2.4 MB" in page.text and "No backup has finished" not in page.text
