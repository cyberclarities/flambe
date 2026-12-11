import json

import httpx
import pytest
import respx
from sqlalchemy import select

from flambe.config import get_settings
from flambe.feeds import kev, osv
from flambe.models import FeedState, Job, KevEntry, Vulnerability, VulnAffected
from flambe.ingest import ingest

BASE = "https://osv.example.test"


def test_record_to_rows_normalises(osv_records):
    v, aff = osv.record_to_rows(osv_records[1])
    assert v["cve_ids"] == ["CVE-2023-32681"] and aff[0]["package_name"] == "requests"
    assert aff[0]["fixed_versions"] == ["2.31.0"]
    v, _ = osv.record_to_rows({"id": "PYSEC-1", "affected": [{"package": {"ecosystem": "PyPI", "name": "Foo_Bar"}}]})
    assert v["cve_ids"] == []


def test_load_from_zip(db, osv_dir):
    out = osv.load_ecosystem(db, "npm")
    assert out["packages_touched"] == 3
    assert db.get(FeedState, "osv:npm").value["loaded"] is True
    assert db.query(VulnAffected).filter_by(ecosystem="npm").count() == 3
    # reloading replaces affected rows instead of duplicating them
    osv.load_ecosystem(db, "npm")
    assert db.query(VulnAffected).filter_by(ecosystem="npm").count() == 3


@respx.mock
def test_incremental_sync_stops_at_last_seen(db, osv_records, monkeypatch, app_payroll, sbom_bytes):
    monkeypatch.setattr(get_settings(), "osv_base_url", BASE)
    db.add(FeedState(key="osv:PyPI", value={"loaded": True, "last_modified": "2026-12-01T00:00:00+00:00"}))
    db.commit()
    ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    db.query(Job).delete()
    db.commit()
    newer = dict(osv_records[1], modified="2026-12-05T00:00:00Z")
    csv_body = (
        "2026-12-05T00:00:00Z,GHSA-j8r2-6x86-q33q\n"
        "2026-11-30T00:00:00Z,PYSEC-OLD-1\n"
    )
    respx.get(f"{BASE}/PyPI/modified_id.csv").respond(200, text=csv_body)
    rec = respx.get(f"{BASE}/PyPI/GHSA-j8r2-6x86-q33q.json").respond(200, json=newer)
    old = respx.get(f"{BASE}/PyPI/PYSEC-OLD-1.json").respond(200, json={})
    out = osv.sync_ecosystem(db, "PyPI")
    assert out == {"ecosystem": "PyPI", "records": 1, "apps_queued": 1}
    assert rec.called and not old.called
    assert db.get(FeedState, "osv:PyPI").value["last_modified"].startswith("2026-12-05")
    assert db.scalar(select(Job.kind)) == "rematch_app"
    assert db.get(Vulnerability, "GHSA-j8r2-6x86-q33q") is not None


@respx.mock
def test_sync_all_keeps_going_when_one_fails(db, monkeypatch):
    monkeypatch.setattr(get_settings(), "osv_base_url", BASE)
    for eco in ("PyPI", "npm"):
        db.add(FeedState(key=f"osv:{eco}", value={"loaded": True, "last_modified": "2026-12-01T00:00:00+00:00"}))
    db.commit()
    respx.get(f"{BASE}/PyPI/modified_id.csv").respond(500)
    respx.get(f"{BASE}/npm/modified_id.csv").respond(200, text="")
    out = {r["ecosystem"]: r for r in osv.sync_all(db)}
    assert "error" in out["PyPI"] and out["npm"]["records"] == 0


@respx.mock
def test_kev_sync_and_refuse_empty(db, monkeypatch):
    url = "https://kev.example.test/kev.json"
    monkeypatch.setattr(get_settings(), "kev_url", url)
    from .conftest import FIX

    respx.get(url).respond(200, content=(FIX / "kev.json").read_bytes())
    assert kev.sync(db)["kev_entries"] == 2
    e = db.get(KevEntry, "CVE-2021-44228")
    assert e.known_ransomware and str(e.due_date) == "2021-12-24"
    respx.get(url).respond(200, json={"vulnerabilities": []})
    with pytest.raises(ValueError, match="refusing"):
        kev.sync(db)
    db.rollback()
    assert db.query(KevEntry).count() == 2
