"""Background worker: pulls public feeds on a schedule, re-matches, and (Phase 2)
emails the service desk. Run with `python -m flambe.worker`."""

from __future__ import annotations

import logging
import signal
import time
import traceback

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import jobs, matching
from .config import get_settings
from .db import new_session
from .feeds import epss, kev, osv
from .models import App, Job

log = logging.getLogger("flambe.worker")


def _rematch_app(s: Session, payload: dict) -> dict:
    app = s.get(App, int(payload["app_id"]))
    if app is None:
        return {"skipped": "no such app"}
    r = matching.match_app(s, app).as_dict()
    s.commit()
    return r


def _rematch_all(s: Session, payload: dict) -> dict:
    total = {"apps": 0, "opened": 0, "closed": 0, "reopened": 0}
    for app in s.scalars(select(App)).all():
        r = matching.match_app(s, app)
        s.commit()
        total["apps"] += 1
        total["opened"] += len(r.opened)
        total["closed"] += len(r.closed)
        total["reopened"] += len(r.reopened)
    return total


HANDLERS = {
    "osv_sync": lambda s, p: osv.sync_all(s),
    "osv_load_ecosystem": lambda s, p: osv.load_ecosystem(s, p["ecosystem"]),
    "kev_sync": lambda s, p: kev.sync(s),
    "epss_sync": lambda s, p: epss.sync(s),
    "rematch_app": _rematch_app,
    "rematch_all": _rematch_all,
}


def run_job(s: Session, job: Job) -> None:
    handler = HANDLERS.get(job.kind)
    if handler is None:
        jobs.finish(s, job, f"unknown job kind {job.kind}", max_attempts=1)
        return
    log.info("job %s %s %s", job.id, job.kind, job.payload)
    try:
        result = handler(s, job.payload)
        log.info("job %s done: %s", job.id, result)
        jobs.finish(s, job)
    except Exception:
        s.rollback()
        err = traceback.format_exc()
        log.error("job %s failed: %s", job.id, err)
        job = s.get(Job, job.id)
        jobs.finish(s, job, err)


def schedule_tick(s: Session) -> None:
    st = get_settings()
    due = jobs.due_schedules(
        s,
        {
            "kev_sync": st.kev_sync_minutes,
            "osv_sync": st.osv_sync_minutes,
            "epss_sync": st.epss_sync_minutes,
            "rematch_all": st.full_rematch_minutes,
        },
    )
    for name in due:
        jobs.enqueue(s, name)
    s.commit()


def run_once(s: Session, max_jobs: int = 100) -> int:
    """Run ready jobs until none are left (or max_jobs). Returns how many ran."""
    n = 0
    while n < max_jobs:
        job = jobs.claim(s)
        if job is None:
            break
        run_job(s, job)
        n += 1
    return n


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    stop = {"flag": False}

    def _stop(*_):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    poll = get_settings().worker_poll_seconds
    log.info("worker started")
    while not stop["flag"]:
        s = new_session()
        try:
            schedule_tick(s)
            ran = run_once(s, max_jobs=10)
        except Exception:
            log.exception("worker loop error")
            ran = 0
        finally:
            s.close()
        if not ran:
            time.sleep(poll)
    log.info("worker stopped")


if __name__ == "__main__":
    main()
