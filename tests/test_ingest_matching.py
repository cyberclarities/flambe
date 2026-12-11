import json

import pytest
from sqlalchemy import select

from flambe import matching
from flambe.feeds import osv
from flambe.ingest import IngestError, ingest
from flambe.models import (
    App, AppSource, AuditLog, Finding, FindingStatus, Job, SbomDocument, Vulnerability,
)
from flambe.triage import TriageError, set_status

from .conftest import sbom_variant


def _open(db, app):
    return {f.package_name: f for f in db.scalars(
        select(Finding).where(Finding.app_id == app.id, Finding.status == FindingStatus.open))}


def _set_version(name, version, purl):
    def m(doc):
        for p in doc["packages"]:
            if p["name"] == name:
                p["versionInfo"] = version
                for r in p.get("externalRefs", []):
                    r["referenceLocator"] = purl
    return m


def test_ingest_finds_kev_and_ranks(loaded, app_payroll, sbom_bytes):
    db = loaded
    res = ingest(db, app_payroll, sbom_bytes, uploaded_by="user:ted")
    assert not res.duplicate and res.package_count == 6 and res.unresolved_count == 1
    assert res.diff["first_version"] is True
    found = _open(db, app_payroll)
    assert set(found) == {"org.apache.logging.log4j:log4j-core", "requests", "lodash", "minimist"}
    log4j = found["org.apache.logging.log4j:log4j-core"]
    assert log4j.kev and log4j.priority == 1 and str(log4j.kev_due_date) == "2021-12-24"
    assert log4j.fixed_versions == ["2.15.0"]  # 2.3.1 is below the installed version, so not a fix
    assert found["requests"].priority == 3 and found["requests"].fixed_versions == ["2.31.0"]
    assert found["minimist"].fixed_versions == ["1.2.6"]
    # withdrawn advisory never opens a finding
    assert "@babel/core" not in found
    assert res.findings == {"opened": 4, "reopened": 0, "closed": 0, "open_total": 4}
    assert db.scalar(select(AuditLog).where(AuditLog.action == "sbom.ingested")) is not None
    # every new finding has an "opened" event
    assert all(len(f.events) == 1 for f in found.values())


def test_duplicate_upload_confirms_freshness(loaded, app_payroll, sbom_bytes):
    db = loaded
    first = ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    again = ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    assert again.duplicate and again.sbom_id == first.sbom_id
    doc = db.get(SbomDocument, first.sbom_id)
    assert doc.confirm_count == 1
    assert db.query(SbomDocument).count() == 1


def test_versioning_upgrade_closes_and_rollback_reopens(loaded, app_payroll, sbom_bytes):
    db = loaded
    v1 = ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    fixed = sbom_variant(_set_version("org.apache.logging.log4j:log4j-core", "2.17.1",
                                      "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"))
    v2 = ingest(db, app_payroll, fixed, uploaded_by="ci")
    assert v2.findings["closed"] == 1
    assert v2.diff["changed"] == 1 and v2.diff["changed_list"][0]["direction"] == "upgraded"
    f = db.scalar(select(Finding).where(Finding.package_name == "org.apache.logging.log4j:log4j-core"))
    assert f.status == FindingStatus.closed and f.close_reason == "fixed_in_new_sbom"

    docs = {d.id: d for d in db.scalars(select(SbomDocument))}
    assert docs[v2.sbom_id].is_current and not docs[v1.sbom_id].is_current
    assert docs[v2.sbom_id].supersedes_id == v1.sbom_id
    # the original bytes are kept exactly
    assert db.get(SbomDocument, v1.sbom_id).raw_bytes == sbom_bytes

    v3 = ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")  # rolled back
    assert v3.findings["reopened"] == 1
    db.refresh(f)
    assert f.status == FindingStatus.open and f.close_reason is None
    assert [e.new_status for e in f.events] == ["open", "closed", "open"]


def test_removed_package_closes_with_reason(loaded, app_payroll, sbom_bytes):
    db = loaded
    ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    gone = sbom_variant(lambda d: d.update(packages=[p for p in d["packages"] if p["name"] != "lodash"]))
    ingest(db, app_payroll, gone, uploaded_by="ci")
    f = db.scalar(select(Finding).where(Finding.package_name == "lodash"))
    assert f.status == FindingStatus.closed and f.close_reason == "package_removed"


def test_withdrawn_advisory_closes_on_rematch(loaded, app_payroll, sbom_bytes, osv_records):
    db = loaded
    ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    rec = next(r for r in osv_records if r["id"] == "GHSA-j8r2-6x86-q33q")
    osv.upsert_records(db, [dict(rec, withdrawn="2026-12-01T00:00:00Z")])
    db.commit()
    r = matching.match_app(db, app_payroll)
    assert len(r.closed) == 1
    f = db.scalar(select(Finding).where(Finding.package_name == "requests"))
    assert f.close_reason == "advisory_withdrawn"


def test_triage_status_survives_rematch(loaded, app_payroll, sbom_bytes):
    from datetime import date, timedelta

    db = loaded
    ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    f = db.scalar(select(Finding).where(Finding.package_name == "lodash"))
    with pytest.raises(TriageError, match="reason"):
        set_status(db, f, FindingStatus.false_positive, "user:ana", "")
    with pytest.raises(TriageError, match="expiry"):
        set_status(db, f, FindingStatus.risk_accepted, "user:ana", "compensating control")
    set_status(db, f, FindingStatus.risk_accepted, "user:ana", "WAF rule 12 blocks the path",
               date.today() + timedelta(days=30))
    matching.match_app(db, app_payroll)
    db.refresh(f)
    assert f.status == FindingStatus.risk_accepted
    with pytest.raises(TriageError):
        set_status(db, f, FindingStatus.closed, "user:ana", "x")


def test_kev_addition_reranks(db, osv_dir, app_payroll, sbom_bytes):
    from flambe.feeds import kev
    from flambe.models import KevEntry

    for eco in ("Maven", "PyPI", "npm"):
        osv.load_ecosystem(db, eco)
    ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    f = db.scalar(select(Finding).where(Finding.package_name == "requests"))
    assert f.priority == 3 and not f.kev
    kev.sync(db)  # log4j only
    db.refresh(f)
    assert f.priority == 3
    db.add(KevEntry(cve_id="CVE-2023-32681"))
    db.commit()
    assert matching.rerank_open(db) == 1
    db.refresh(f)
    assert f.priority == 1 and f.kev and "Re-ranked P3 to P1" in f.events[-1].reason


def test_new_ecosystem_queues_load(db, app_payroll, sbom_bytes):
    res = ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    assert res.new_ecosystems == ["Maven", "PyPI", "npm"]
    kinds = sorted((j.kind, j.payload["ecosystem"]) for j in db.scalars(select(Job)))
    assert kinds == [("osv_load_ecosystem", "Maven"), ("osv_load_ecosystem", "PyPI"), ("osv_load_ecosystem", "npm")]
    # a second upload doesn't queue duplicates
    ingest(db, app_payroll, sbom_variant(lambda d: d.update(name="v2")), uploaded_by="ci")
    assert db.query(Job).count() == 3


def test_rejected_upload_stores_nothing(db, app_payroll):
    with pytest.raises(IngestError, match="CycloneDX"):
        ingest(db, app_payroll, json.dumps({"bomFormat": "CycloneDX"}).encode(), uploaded_by="ci")
    assert db.query(SbomDocument).count() == 0
    assert db.scalar(select(AuditLog.action)) == "sbom.rejected"


def test_size_cap(db, app_payroll, monkeypatch):
    from flambe.config import get_settings

    monkeypatch.setattr(get_settings(), "max_sbom_mb", 1)
    with pytest.raises(IngestError) as e:
        ingest(db, app_payroll, b" " * (1024 * 1024 + 1), uploaded_by="ci")
    assert e.value.status_code == 413


def test_two_apps_share_package_rows(loaded, sbom_bytes):
    db = loaded
    a = App(slug="a", name="A", source=AppSource.github)
    b = App(slug="b", name="B", source=AppSource.vendor, expected_refresh_days=180)
    db.add_all([a, b])
    db.commit()
    ingest(db, a, sbom_bytes, uploaded_by="ci")
    ingest(db, b, sbom_bytes, uploaded_by="ci")
    assert db.query(Finding).count() == 8
    assert sorted(matching.apps_holding(db, {("npm", "lodash")})) == [a.id, b.id]
    # an internet-facing flag doesn't change Phase 1 ranking without EPSS
    assert {f.priority for f in db.scalars(select(Finding).where(Finding.kev.is_(True)))} == {1}
    assert db.get(Vulnerability, "GHSA-jfh8-c2jp-5v3q").cve_ids == ["CVE-2021-44228"]


def test_aliases_collapse_into_one_finding(loaded, app_payroll, sbom_bytes, osv_records):
    """OSV ships the same requests flaw as GHSA-j8r2 and PYSEC-2023-74. One finding, not two."""
    db = loaded
    ghsa = next(r for r in osv_records if r["id"] == "GHSA-j8r2-6x86-q33q")
    pysec = dict(ghsa, id="PYSEC-2023-74", aliases=["CVE-2023-32681", "GHSA-j8r2-6x86-q33q"])
    pysec["affected"] = [dict(ghsa["affected"][0], ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}])]
    osv.upsert_records(db, [pysec])
    db.commit()
    ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    fs = list(db.scalars(select(Finding).where(Finding.package_name == "requests")))
    assert [f.vulnerability_id for f in fs] == ["GHSA-j8r2-6x86-q33q"]


def test_existing_alias_finding_keeps_its_id_and_duplicates_close(loaded, app_payroll, sbom_bytes, osv_records):
    db = loaded
    ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")  # only the GHSA exists: one finding
    first = db.scalar(select(Finding).where(Finding.package_name == "requests"))
    # simulate a duplicate created before alias collapsing existed
    dup = Finding(app_id=app_payroll.id, type=first.type, ecosystem="PyPI", package_name="requests",
                  package_id=first.package_id, vulnerability_id=None, priority=3)
    ghsa = next(r for r in osv_records if r["id"] == "GHSA-j8r2-6x86-q33q")
    osv.upsert_records(db, [dict(ghsa, id="PYSEC-2023-74", aliases=["GHSA-j8r2-6x86-q33q"])])
    dup.vulnerability_id = "PYSEC-2023-74"
    db.add(dup)
    db.commit()
    matching.match_app(db, app_payroll)
    db.refresh(first)
    db.refresh(dup)
    assert first.status == FindingStatus.open
    assert dup.status == FindingStatus.closed and dup.close_reason == "duplicate_alias"
    assert "tracked as GHSA-j8r2-6x86-q33q" in dup.events[-1].reason


def test_spdx3_ingest_matches_like_spdx2(loaded, app_payroll):
    from .conftest import FIX

    db = loaded
    res = ingest(db, app_payroll, (FIX / "app-v3.spdx.json").read_bytes(), uploaded_by="user:ted")
    assert res.package_count == 4 and res.unresolved_count == 1
    found = _open(db, app_payroll)
    assert {"org.apache.logging.log4j:log4j-core", "requests"} <= set(found)
    assert found["org.apache.logging.log4j:log4j-core"].kev
