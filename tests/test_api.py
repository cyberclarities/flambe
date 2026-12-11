import json
from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient

from flambe.auth import tokens
from flambe.models import App, Role, TokenKind

from .conftest import make_user


@pytest.fixture
def client():
    from flambe.web.app import create_app

    return TestClient(create_app())


def bearer(db, kind, **kw):
    _, plain = tokens.create(db, kind, "test", **kw)
    db.commit()
    return {"Authorization": f"Bearer {plain}"}


@pytest.fixture
def ci(db, app_payroll):
    return bearer(db, TokenKind.app_ingest, app_id=app_payroll.id)


@pytest.fixture
def analyst_h(db):
    u, _ = make_user(db, "ana", Role.analyst)
    return bearer(db, TokenKind.personal, user_id=u.id)


@pytest.fixture
def viewer_h(db):
    u, _ = make_user(db, "vic", Role.viewer)
    return bearer(db, TokenKind.personal, user_id=u.id)


def test_health_and_auth_required(client, db):
    assert client.get("/api/v1/health").json() == {"status": "ok"}
    r = client.get("/api/v1/findings")
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    assert client.get("/api/v1/findings", headers={"Authorization": "Bearer flb_x_y"}).status_code == 401


def test_ci_token_ingest_only_its_app(client, db, loaded, app_payroll, ci, sbom_bytes):
    other = App(slug="hr", name="HR", source="github")
    db.add(other)
    db.commit()
    r = client.post("/api/v1/apps/payroll/sboms", content=sbom_bytes, headers={**ci, "Content-Type": "application/json"})
    assert r.status_code == 201, r.text
    assert r.json()["findings"]["opened"] == 4
    r = client.post("/api/v1/apps/payroll/sboms", content=sbom_bytes, headers=ci)
    assert r.status_code == 200 and r.json()["duplicate"]
    assert client.post("/api/v1/apps/hr/sboms", content=sbom_bytes, headers=ci).status_code == 403
    # an ingest token can't read findings
    assert client.get("/api/v1/findings", headers=ci).status_code == 403
    r = client.post("/api/v1/apps/payroll/sboms", content=b"{}", headers=ci)
    assert r.status_code == 422 and "spdxVersion" in r.json()["detail"]
    assert client.post("/api/v1/apps/nope/sboms", content=sbom_bytes, headers=ci).status_code == 404


def test_multipart_upload(client, db, loaded, app_payroll, ci, sbom_bytes):
    r = client.post("/api/v1/apps/payroll/sboms", files={"file": ("sbom.json", sbom_bytes, "application/json")}, headers=ci)
    assert r.status_code == 201


def test_roles(client, db, loaded, app_payroll, viewer_h, sbom_bytes):
    assert client.post("/api/v1/apps/payroll/sboms", content=sbom_bytes, headers=viewer_h).status_code == 403
    dev, _ = make_user(db, "dee", Role.developer)
    dev_h = bearer(db, TokenKind.personal, user_id=dev.id)
    assert client.post("/api/v1/apps/payroll/sboms", content=sbom_bytes, headers=dev_h).status_code == 403
    app_payroll.developers.append(dev)
    db.commit()
    assert client.post("/api/v1/apps/payroll/sboms", content=sbom_bytes, headers=dev_h).status_code == 201
    body = {"slug": "new-app", "name": "New", "source": "vendor"}
    assert client.post("/api/v1/apps", json=body, headers=viewer_h).status_code == 403
    svc = bearer(db, TokenKind.service)
    assert client.get("/api/v1/findings", headers=svc).status_code == 403


def test_admin_creates_app(client, db):
    u, _ = make_user(db, "root", Role.admin)
    h = bearer(db, TokenKind.personal, user_id=u.id)
    r = client.post("/api/v1/apps", json={"slug": "vendor-x", "name": "Vendor X", "source": "vendor"}, headers=h)
    assert r.status_code == 201 and r.json()["expected_refresh_days"] == 180
    assert client.post("/api/v1/apps", json={"slug": "vendor-x", "name": "X", "source": "vendor"}, headers=h).status_code == 409
    assert client.post("/api/v1/apps", json={"slug": "Bad Slug", "name": "X", "source": "vendor"}, headers=h).status_code == 422


def test_findings_filters_csv_and_triage(client, db, loaded, app_payroll, ci, analyst_h, viewer_h, sbom_bytes):
    client.post("/api/v1/apps/payroll/sboms", content=sbom_bytes, headers=ci)
    r = client.get("/api/v1/findings", headers=viewer_h).json()
    assert r["total"] == 4 and r["items"][0]["priority"] == "P1" and r["items"][0]["kev"]
    top = r["items"][0]
    assert top["link"] == f"https://flambe.example.test/findings/{top['id']}"
    assert client.get("/api/v1/findings?kev=true", headers=viewer_h).json()["total"] == 1
    assert client.get("/api/v1/findings?min_priority=P1", headers=viewer_h).json()["total"] == 1
    assert client.get("/api/v1/findings?min_priority=P9", headers=viewer_h).status_code == 422
    csv = client.get("/api/v1/findings?format=csv", headers=viewer_h)
    assert csv.headers["content-type"].startswith("text/csv") and csv.text.count("\n") == 5

    fid = top["id"]
    body = {"status": "false_positive", "reason": "not reachable"}
    assert client.post(f"/api/v1/findings/{fid}/status", json=body, headers=viewer_h).status_code == 403
    assert client.post(f"/api/v1/findings/{fid}/status", json={"status": "false_positive"}, headers=analyst_h).status_code == 422
    until = (date.today() + timedelta(days=14)).isoformat()
    r = client.post(f"/api/v1/findings/{fid}/status", json={"status": "risk_accepted", "reason": "isolated host", "accepted_until": until}, headers=analyst_h)
    assert r.status_code == 200 and r.json()["status"] == "risk_accepted"
    assert client.post(f"/api/v1/findings/{fid}/notes", json={"note": "ticket 42"}, headers=analyst_h).status_code == 201
    events = client.get(f"/api/v1/findings/{fid}", headers=viewer_h).json()["events"]
    assert [e["new_status"] for e in events] == ["open", "risk_accepted", "risk_accepted"]
    assert client.get("/api/v1/findings", headers=viewer_h).json()["total"] == 3


def test_sbom_history_endpoints(client, db, loaded, app_payroll, ci, viewer_h, sbom_bytes):
    sid = client.post("/api/v1/apps/payroll/sboms", content=sbom_bytes, headers=ci).json()["sbom_id"]
    lst = client.get("/api/v1/apps/payroll/sboms", headers=viewer_h).json()
    assert lst[0]["id"] == sid and lst[0]["is_current"] and lst[0]["packages"] == 6
    raw = client.get(f"/api/v1/apps/payroll/sboms/{sid}/raw", headers=viewer_h)
    assert raw.content == sbom_bytes
    pk = client.get(f"/api/v1/apps/payroll/sboms/{sid}/packages", headers=viewer_h).json()
    assert {p["purl"] for p in pk} >= {"pkg:npm/minimist@1.2.5", "pkg:pypi/requests@2.25.0"}
    apps = client.get("/api/v1/apps", headers=viewer_h).json()
    assert apps[0]["kev_findings"] == 1 and apps[0]["worst_priority"] == "P1"


def test_search(client, db, loaded, app_payroll, ci, viewer_h, sbom_bytes):
    client.post("/api/v1/apps/payroll/sboms", content=sbom_bytes, headers=ci)
    r = client.get("/api/v1/search", params={"q": "CVE-2021-44228"}, headers=viewer_h).json()
    assert r["kind"] == "vulnerability" and r["kev"][0]["cve"] == "CVE-2021-44228"
    assert [h["app"] for h in r["hits"]] == ["payroll"] and r["hits"][0]["findings"][0]["kev"]
    r = client.get("/api/v1/search", params={"q": "ghsa-35jh-r3h4-6jhm"}, headers=viewer_h).json()
    assert r["hits"][0]["purl"] == "pkg:npm/lodash@4.17.20"
    r = client.get("/api/v1/search", params={"q": "pkg:maven/org.apache.logging.log4j/log4j-core"}, headers=viewer_h).json()
    assert r["kind"] == "purl" and len(r["hits"]) == 1
    r = client.get("/api/v1/search", params={"q": "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"}, headers=viewer_h).json()
    assert r["hits"] == []
    r = client.get("/api/v1/search", params={"q": "mini"}, headers=viewer_h).json()
    assert r["kind"] == "name" and r["hits"][0]["purl"] == "pkg:npm/minimist@1.2.5"
    r = client.get("/api/v1/search", params={"q": "CVE-2030-99999"}, headers=viewer_h).json()
    assert r["hits"] == [] and "No advisory" in r["note"]
    csv = client.get("/api/v1/search", params={"q": "CVE-2021-44228", "format": "csv"}, headers=viewer_h)
    assert "KEV" in csv.text


def test_cli_against_api(client, db, loaded, app_payroll, ci, viewer_h, sbom_bytes, tmp_path, monkeypatch, capsys):
    """The CLI is a thin client; drive it against the in-process app."""
    import httpx

    from flambe import cli

    f = tmp_path / "sbom.json"
    f.write_bytes(sbom_bytes)

    def fake_client(args, _h={}):
        return httpx.Client(transport=client._transport, base_url="http://testserver",
                            headers={"Authorization": monkeypatch_token["v"]})

    monkeypatch_token = {"v": ci["Authorization"]}
    monkeypatch.setattr(cli, "_client", fake_client)
    assert cli.main(["ingest", "--app", "payroll", str(f)]) == 0
    assert "stored SBOM" in capsys.readouterr().out
    monkeypatch_token["v"] = viewer_h["Authorization"]
    assert cli.main(["findings", "--app", "payroll", "--kev"]) == 0
    out = capsys.readouterr().out
    assert "P1 KEV" in out and "log4j-core@2.14.1" in out
    assert cli.main(["who-has", "CVE-2021-44228"]) == 0
    assert "payroll" in capsys.readouterr().out
