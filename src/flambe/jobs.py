"""Postgres-backed job queue and schedule. No Redis: jobs are rows, claimed with
SELECT ... FOR UPDATE SKIP LOCKED so more than one worker can run safely."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from .models import Job, Schedule

# Job kinds that another service runs. The worker never claims these.
#   db_backup: the backup service (deploy/backup/flambe-backup.sh), which has
#   the database owner's credentials and the ./backup mount that the worker lacks.
EXTERNAL_KINDS = ("db_backup",)


def now() -> datetime:
    return datetime.now(timezone.utc)


def enqueue(session: Session, kind: str, payload: dict | None = None, delay_seconds: int = 0,
            dedupe: bool = True) -> Job | None:
    """Queue a job. With dedupe, an identical job that is still queued is reused."""
    payload = payload or {}
    if dedupe:
        existing = session.scalars(
            select(Job).where(Job.kind == kind, Job.status == "queued", Job.payload == payload)
        ).first()
        if existing is not None:
            return existing
    job = Job(kind=kind, payload=payload, run_after=now() + timedelta(seconds=delay_seconds))
    session.add(job)
    session.flush()
    return job


def claim(session: Session) -> Job | None:
    row = session.execute(
        text(
            """
            UPDATE job SET status = 'running', started_at = now(), attempts = attempts + 1
            WHERE id = (
                SELECT id FROM job
                WHERE status = 'queued' AND run_after <= now()
                  AND kind <> ALL(:external)
                ORDER BY run_after, id
                FOR UPDATE SKIP LOCKED
                LIMIT 1
            )
            RETURNING id
            """
        ),
        {"external": list(EXTERNAL_KINDS)},
    ).first()
    session.commit()
    if row is None:
        return None
    return session.get(Job, row[0], populate_existing=True)


def finish(session: Session, job: Job, error: str | None = None, max_attempts: int = 3) -> None:
    job.finished_at = now()
    if error is None:
        job.status = "done"
        job.last_error = None
    elif job.attempts < max_attempts:
        job.status = "queued"
        job.last_error = error[:4000]
        job.run_after = now() + timedelta(minutes=5 * job.attempts)
    else:
        job.status = "failed"
        job.last_error = error[:4000]
    session.commit()


def due_schedules(session: Session, intervals: dict[str, int]) -> list[str]:
    """Return schedule names that are due, and push their next run forward.
    `intervals` maps schedule name -> minutes."""
    t = now()
    due: list[str] = []
    for name, minutes in intervals.items():
        sched = session.get(Schedule, name, with_for_update={"skip_locked": True})
        if sched is None:
            session.add(Schedule(name=name, next_run_at=t + timedelta(minutes=minutes), last_run_at=t))
            due.append(name)  # first start: run everything once
        elif sched.next_run_at <= t:
            sched.last_run_at = t
            sched.next_run_at = t + timedelta(minutes=minutes)
            due.append(name)
    session.commit()
    return due
