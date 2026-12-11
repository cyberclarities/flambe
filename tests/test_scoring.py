"""Scoring at ingest: CVSS computed from OSV vectors, EPSS from the daily file, and the
counts the upload returns so CI can gate on them."""

import gzip

import pytest
from sqlalchemy import select

from flambe import cli, matching
from flambe.config import get_settings
from flambe.feeds import epss, osv
from flambe.ingest import ingest
from flambe.models import EpssScore, FeedState, Finding, Vulnerability



def test_cvss_score_from_vectors(osv_records):
    v, _ = osv.record_to_rows(osv_records[0])
    assert v["cvss_vector"].startswith("CVSS:3.1/") and v["cvss_score"] == 10.0
    v4 = {"id": "GHSA-v4", "severity": [{"type": "CVSS_V4",
          "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}
    v, _ = osv.record_to_rows(v4)
    assert v["cvss_score"] == 9.3
    # v3 wins when both are present, because the P2 threshold is a v3 number
    both = dict(v4, severity=v4["severity"] + osv_records[0]["severity"])
    assert osv.record_to_rows(both)[0]["cvss_score"] == 10.0
    bad = {"id": "GHSA-bad", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/garbage"}]}
    assert osv.record_to_rows(bad)[0]["cvss_score"] is None
    assert osv.record_to_rows({"id": "GHSA-none"})[0]["cvss_score"] is None


def test_epss_sync_loads_latest_day_and_refuses_empty(db, osv_dir, tmp_path, monkeypatch):
    out = epss.sync(db)
    assert out["epss_scores"] == 3 and out["model_version"] == "v2026.06.15"
    assert out["score_date"] == "2026-12-10"
    row = db.scalar(select(EpssScore).where(EpssScore.cve_id == "CVE-2023-32681"))
    assert row.percentile == 0.4 and str(row.score_date) == "2026-12-10"
    assert db.get(FeedState, "epss").value["model_version"] == "v2026.06.15"

    # a second day replaces the first instead of piling up history
    epss.sync(db)
    assert db.query(EpssScore).count() == 3

    empty = tmp_path / "empty.csv.gz"
    empty.write_bytes(gzip.compress(b"#model_version:v9,score_date:2026-12-11\ncve,epss,percentile\n"))
    monkeypatch.setattr(get_settings(), "epss_url", f"file://{empty}")
    with pytest.raises(ValueError, match="refusing"):
        epss.sync(db)
    db.rollback()
    assert db.query(EpssScore).count() == 3


def test_epss_and_cvss_change_priority(loaded, app_payroll, sbom_bytes):
    db = loaded
    ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    req = db.scalar(select(Finding).where(Finding.package_name == "requests"))
    assert req.priority == 3

    epss.sync(db)  # requests' CVE sits at the 40th percentile: still P3
    db.refresh(req)
    assert req.priority == 3 and req.epss_percentile == 0.4

    # Internet-facing app and a high percentile: P1
    db.query(EpssScore).filter_by(cve_id="CVE-2023-32681").update({"percentile": 0.96})
    db.commit()
    assert matching.rerank_open(db) == 1
    db.refresh(req)
    assert req.priority == 1 and "EPSS percentile 96%" in req.priority_reason

    # Same percentile on an internal app: P2
    app_payroll.internet_facing = False
    db.commit()
    matching.rerank_open(db)
    db.refresh(req)
    assert req.priority == 2

    # CVSS alone: 7.0 or more with a fix available is P2
    db.query(EpssScore).delete()
    db.get(Vulnerability, req.vulnerability_id).cvss_score = 7.5
    db.commit()
    matching.rerank_open(db)
    db.refresh(req)
    assert req.priority == 2 and req.priority_reason.startswith("CVSS 7.5")


def test_new_findings_are_scored_at_ingest(loaded, app_payroll, sbom_bytes):
    db = loaded
    epss.sync(db)
    db.query(EpssScore).filter_by(cve_id="CVE-2021-23337").update({"percentile": 0.97})
    db.commit()
    ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    lodash = db.scalar(select(Finding).where(Finding.package_name == "lodash"))
    assert lodash.priority == 1 and lodash.epss_percentile == 0.97


def test_upload_reports_open_counts_even_when_duplicate(loaded, app_payroll, sbom_bytes):
    db = loaded
    first = ingest(db, app_payroll, sbom_bytes, uploaded_by="ci").as_dict()
    assert first["open_by_priority"] == {"P1": 1, "P2": 0, "P3": 3, "P4": 0}
    assert first["open_kev"] == 1
    again = ingest(db, app_payroll, sbom_bytes, uploaded_by="ci").as_dict()
    assert again["duplicate"] and again["open_by_priority"] == first["open_by_priority"]


@pytest.mark.parametrize("res, level, code", [
    ({"open_by_priority": {"P1": 1, "P2": 0, "P3": 3, "P4": 0}}, 1, 2),
    ({"open_by_priority": {"P1": 0, "P2": 0, "P3": 3, "P4": 0}}, 1, 0),
    ({"open_by_priority": {"P1": 0, "P2": 0, "P3": 3, "P4": 0}}, 3, 2),
    ({"open_by_priority": {"P1": 0, "P2": 0, "P3": 0, "P4": 0}, "duplicate": True}, 2, 0),
    ({"duplicate": True}, 1, 3),                                    # old server: fail closed
    ({"open_by_priority": {"P1": "x"}}, 1, 3),                      # unreadable: fail closed
    ({"open_by_priority": {"P1": 0}, "new_ecosystems": ["npm"]}, 1, 3),  # still loading
])
def test_cli_gate_fails_closed(res, level, code):
    assert cli._gate(res, level) == code


def test_cli_gate_uses_upload_response(monkeypatch, tmp_path, capsys):
    """An app_ingest token can't read /findings; the gate must not need to."""
    sbom = tmp_path / "s.json"
    sbom.write_text("{}")
    calls = []

    class FakeResp:
        status_code = 200

        def json(self):
            return {"duplicate": True, "sbom_id": 1, "package_count": 4, "unresolved_count": 0,
                    "open_by_priority": {"P1": 1, "P2": 0, "P3": 0, "P4": 0}, "open_kev": 1}

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, **kw):
            calls.append(("POST", url))
            return FakeResp()

        def get(self, url, **kw):  # pragma: no cover - would be the old, broken path
            calls.append(("GET", url))
            raise AssertionError("the gate must not call the findings API")

    monkeypatch.setattr(cli, "_client", lambda args: FakeClient())
    code = cli.main(["ingest", "--app", "payroll", "--fail-on", "p1", str(sbom)])
    assert code == 2 and calls == [("POST", "/api/v1/apps/payroll/sboms")]
    assert "Open: P1 1" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["ingest", "--app", "payroll", "--fail-on", "P7", str(sbom)])


def test_admin_rescore_backfills(db, osv_records):
    from flambe import admin

    osv.upsert_records(db, osv_records)
    v = db.get(Vulnerability, "GHSA-jfh8-c2jp-5v3q")
    v.cvss_score = None  # as stored by a release that didn't compute scores
    db.commit()
    admin.cmd_rescore(None)
    db.expire_all()
    assert db.get(Vulnerability, "GHSA-jfh8-c2jp-5v3q").cvss_score == 10.0
