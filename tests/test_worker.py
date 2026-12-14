from datetime import timedelta

from sqlalchemy import select

from flambe import jobs, worker
from flambe.feeds import kev as kevfeed
from flambe.models import FeedState, Finding, Job, KevEntry, Schedule


def test_queue_claim_finish_and_retry(db):
    j = jobs.enqueue(db, "noop", {"a": 1})
    assert jobs.enqueue(db, "noop", {"a": 1}).id == j.id  # dedupe while queued
    db.commit()
    got = jobs.claim(db)
    assert got.id == j.id and got.status == "running" and jobs.claim(db) is None
    jobs.finish(db, got, "boom")
    assert got.status == "queued" and got.last_error == "boom"
    got.run_after = jobs.now() - timedelta(seconds=1)
    db.commit()
    got = jobs.claim(db)
    got.attempts = 3
    jobs.finish(db, got, "boom again")
    assert got.status == "failed"


def test_schedule_runs_once_then_waits(db):
    assert sorted(jobs.due_schedules(db, {"a": 60, "b": 5})) == ["a", "b"]
    assert jobs.due_schedules(db, {"a": 60, "b": 5}) == []
    db.get(Schedule, "b").next_run_at = jobs.now() - timedelta(seconds=1)
    db.commit()
    assert jobs.due_schedules(db, {"a": 60, "b": 5}) == ["b"]


def test_worker_end_to_end(db, osv_dir, app_payroll, sbom_bytes):
    """Upload before any advisories exist; the worker loads them and the findings appear."""
    from flambe.ingest import ingest

    res = ingest(db, app_payroll, sbom_bytes, uploaded_by="ci")
    assert res.findings["opened"] == 0 and res.new_ecosystems
    worker.schedule_tick(db)  # queues kev_sync, osv_sync, rematch_all
    ran = worker.run_once(db)
    assert ran >= 6
    assert db.query(KevEntry).count() == 2
    assert all(db.get(FeedState, f"osv:{e}").value["loaded"] for e in ("Maven", "PyPI", "npm"))
    open_ = list(db.scalars(select(Finding)))
    assert len(open_) == 4 and sum(f.kev for f in open_) == 1
    assert db.scalar(select(Job).where(Job.status != "done")) is None


def test_unknown_and_failing_jobs(db, monkeypatch):
    jobs.enqueue(db, "mystery")
    db.commit()
    worker.run_once(db)
    assert db.scalar(select(Job.status)) == "failed"

    def broken(s):
        raise RuntimeError("feed down")

    monkeypatch.setattr(kevfeed, "sync", broken)
    monkeypatch.setitem(worker.HANDLERS, "kev_sync", lambda s, p: kevfeed.sync(s))
    jobs.enqueue(db, "kev_sync")
    db.commit()
    worker.run_once(db)
    j = db.scalar(select(Job).where(Job.kind == "kev_sync"))
    assert j.status == "queued" and "feed down" in j.last_error


def test_worker_skips_backup_jobs(db):
    backup = jobs.enqueue(db, "db_backup", {"trigger": "manual", "by": "root"})
    other = jobs.enqueue(db, "noop")
    db.commit()
    got = jobs.claim(db)
    assert got.id == other.id and jobs.claim(db) is None
    db.refresh(backup)
    assert backup.status == "queued"
