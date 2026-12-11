"""The numbers behind the Dashboard: what we have, what needs attention, and how long
open findings have been open. Read-only; every figure links to the list behind it."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from statistics import median

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session, joinedload

from .config import get_settings
from .models import App, Finding, FindingEvent, FindingStatus, Job, SbomDocument

# Age bands for open findings, in whole days since Flambe first saw them.
AGE_BANDS: list[tuple[str, int, int | None]] = [
    ("0–7 days", 0, 7),
    ("8–30 days", 8, 30),
    ("31–90 days", 31, 90),
    ("91–180 days", 91, 180),
    ("Over 180 days", 181, None),
]

FEEDS = [
    ("osv_sync", "OSV advisories", "osv_sync_minutes"),
    ("kev_sync", "CISA KEV", "kev_sync_minutes"),
    ("epss_sync", "EPSS scores", "epss_sync_minutes"),
    ("rematch_all", "Full re-match", "full_rematch_minutes"),
]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def age_days(first_seen: datetime, now: datetime | None = None) -> int:
    return max(0, ((now or _now()) - first_seen).days)


@dataclass
class FeedStatus:
    kind: str
    label: str
    every_minutes: int
    last_ok: datetime | None
    last_failed: datetime | None
    last_error: str | None
    queued: int
    retrying: bool = False

    @property
    def behind(self) -> bool:
        """No successful run within twice the interval (or ever)."""
        if self.last_ok is None:
            return True
        return _now() - self.last_ok > timedelta(minutes=2 * self.every_minutes)

    @property
    def failing(self) -> bool:
        return self.retrying or (self.last_failed is not None and (self.last_ok is None or self.last_failed > self.last_ok))


def feed_status(db: Session) -> list[FeedStatus]:
    st = get_settings()
    out = []
    for kind, label, attr in FEEDS:
        last_ok = db.scalar(select(func.max(Job.finished_at)).where(Job.kind == kind, Job.status == "done"))
        failed = db.execute(
            select(Job.finished_at, Job.last_error)
            .where(Job.kind == kind, Job.status == "failed")
            .order_by(Job.finished_at.desc().nulls_last())
            .limit(1)
        ).first()
        queued = db.scalar(select(func.count(Job.id)).where(Job.kind == kind, Job.status.in_(["queued", "running"])))
        retry = db.execute(
            select(Job.finished_at, Job.last_error)
            .where(Job.kind == kind, Job.status == "queued", Job.last_error.is_not(None))
            .order_by(Job.id.desc()).limit(1)
        ).first()
        err_row = retry or failed
        err = (err_row[1] or "").strip().splitlines()[-1][:300] if err_row and err_row[1] else None
        out.append(FeedStatus(kind, label, getattr(st, attr), last_ok, failed[0] if failed else None,
                              err, int(queued or 0), retrying=retry is not None))
    return out


@dataclass
class Dashboard:
    open_total: int = 0
    open_by_priority: dict[int, int] = field(default_factory=dict)
    kev_open: int = 0
    kev_overdue: int = 0
    kev_due_soon: int = 0
    accepted: int = 0
    accepted_expired: int = 0
    accepted_kev: int = 0
    apps_total: int = 0
    apps_stale: list[dict] = field(default_factory=list)
    apps_never: list[App] = field(default_factory=list)
    unresolved_apps: list[dict] = field(default_factory=list)
    median_age: int | None = None
    oldest_age: int | None = None
    age_matrix: list[dict] = field(default_factory=list)  # one row per priority
    age_totals: list[int] = field(default_factory=list)
    oldest: list[tuple[Finding, int]] = field(default_factory=list)
    kev_list: list[tuple[Finding, int | None]] = field(default_factory=list)
    by_app: list[dict] = field(default_factory=list)
    trend: list[dict] = field(default_factory=list)
    new_30: int = 0
    closed_30: int = 0
    feeds: list[FeedStatus] = field(default_factory=list)
    recent_sboms: list[SbomDocument] = field(default_factory=list)

    @property
    def attention(self) -> int:
        return (self.kev_overdue + self.accepted_expired + self.accepted_kev + len(self.apps_stale)
                + len(self.apps_never) + sum(1 for f in self.feeds if f.behind or f.failing))


def _band(age: int) -> int:
    for i, (_, lo, hi) in enumerate(AGE_BANDS):
        if age >= lo and (hi is None or age <= hi):
            return i
    return len(AGE_BANDS) - 1


def _open_trend(db: Session, weeks: int = 12) -> list[dict]:
    """Open findings at the end of each of the last `weeks` weeks, rebuilt from each
    finding's first-seen time and its status history."""
    now = _now()
    points = [now - timedelta(weeks=weeks - 1 - i) for i in range(weeks)]
    firsts = dict(db.execute(select(Finding.id, Finding.first_seen)).all())
    events: dict[int, list[tuple[datetime, str]]] = {}
    for fid, at, new in db.execute(
        select(FindingEvent.finding_id, FindingEvent.at, FindingEvent.new_status).order_by(FindingEvent.at)
    ):
        events.setdefault(fid, []).append((at, new))
    out = []
    for t in points:
        n = 0
        for fid, first in firsts.items():
            if first > t:
                continue
            status = "open"
            for at, new in events.get(fid, ()):
                if at > t:
                    break
                status = new
            n += status == "open"
        out.append({"at": t, "open": n})
    return out


def build(db: Session) -> Dashboard:
    now = _now()
    today = date.today()
    d = Dashboard()

    open_rows = list(db.scalars(
        select(Finding).where(Finding.status == FindingStatus.open)
        .options(joinedload(Finding.app), joinedload(Finding.package))
    ).unique())
    d.open_total = len(open_rows)
    d.open_by_priority = {n: 0 for n in (1, 2, 3, 4)}
    matrix = {n: [0] * len(AGE_BANDS) for n in (1, 2, 3, 4)}
    ages = []
    for f in open_rows:
        a = age_days(f.first_seen, now)
        ages.append(a)
        d.open_by_priority[f.priority] = d.open_by_priority.get(f.priority, 0) + 1
        matrix.setdefault(f.priority, [0] * len(AGE_BANDS))[_band(a)] += 1
        if f.kev:
            d.kev_open += 1
            due = (f.kev_due_date - today).days if f.kev_due_date else None
            if due is not None and due < 0:
                d.kev_overdue += 1
            elif due is not None and due <= 14:
                d.kev_due_soon += 1
            d.kev_list.append((f, due))
    d.kev_list.sort(key=lambda x: (x[1] is None, x[1] if x[1] is not None else 0))
    d.kev_list = d.kev_list[:10]
    d.median_age = int(median(ages)) if ages else None
    d.oldest_age = max(ages) if ages else None
    # P4 (outdated, no known vulnerability) arrives in a later phase; show its row once it has findings.
    shown = [n for n in (1, 2, 3, 4) if n < 4 or sum(matrix[n])]
    d.age_matrix = [{"priority": n, "cells": matrix[n], "total": sum(matrix[n])} for n in shown]
    d.age_totals = [sum(matrix[n][i] for n in (1, 2, 3, 4)) for i in range(len(AGE_BANDS))]
    d.oldest = sorted(((f, age_days(f.first_seen, now)) for f in open_rows if f.priority <= 3),
                      key=lambda x: (-x[1], x[0].priority))[:10]

    acc = list(db.scalars(select(Finding).where(Finding.status == FindingStatus.risk_accepted)))
    d.accepted = len(acc)
    d.accepted_expired = sum(1 for f in acc if f.accepted_until and f.accepted_until < today)
    d.accepted_kev = sum(1 for f in acc if f.kev)

    apps = list(db.scalars(select(App).order_by(App.name)))
    d.apps_total = len(apps)
    per_app: dict[int, dict] = {a.id: {"app": a, "open": 0, "kev": 0, "worst": None, "oldest": None,
                                       "p": {1: 0, 2: 0, 3: 0, 4: 0}} for a in apps}
    for f in open_rows:
        r = per_app.get(f.app_id)
        if r is None:
            continue
        r["open"] += 1
        r["kev"] += int(f.kev)
        r["p"][f.priority] = r["p"].get(f.priority, 0) + 1
        r["worst"] = f.priority if r["worst"] is None else min(r["worst"], f.priority)
        a = age_days(f.first_seen, now)
        r["oldest"] = a if r["oldest"] is None else max(r["oldest"], a)
    for a in apps:
        r = per_app[a.id]
        r["sbom_age"] = age_days(a.last_sbom_at, now) if a.last_sbom_at else None
        r["stale"] = r["sbom_age"] is not None and r["sbom_age"] > a.expected_refresh_days
        if a.last_sbom_at is None:
            d.apps_never.append(a)
        elif r["stale"]:
            d.apps_stale.append(r)
    d.apps_stale.sort(key=lambda r: -r["sbom_age"])
    d.by_app = sorted(per_app.values(),
                      key=lambda r: (r["worst"] or 9, -r["kev"], -r["open"], r["app"].name))

    current = db.execute(
        select(App, SbomDocument.package_count, SbomDocument.unresolved_count)
        .join(SbomDocument, and_(SbomDocument.app_id == App.id, SbomDocument.is_current.is_(True)))
        .where(SbomDocument.unresolved_count > 0)
        .order_by(SbomDocument.unresolved_count.desc())
    ).all()
    d.unresolved_apps = [{"app": a, "packages": pc, "unresolved": uc,
                          "share": (uc / pc) if pc else 0} for a, pc, uc in current]

    d.trend = _open_trend(db)
    since = now - timedelta(days=30)
    d.new_30 = int(db.scalar(select(func.count(Finding.id)).where(Finding.first_seen >= since)) or 0)
    d.closed_30 = int(db.scalar(
        select(func.count(func.distinct(FindingEvent.finding_id)))
        .where(FindingEvent.at >= since, FindingEvent.new_status == FindingStatus.closed.value)
    ) or 0)
    d.feeds = feed_status(db)
    d.recent_sboms = list(db.scalars(
        select(SbomDocument).options(joinedload(SbomDocument.app))
        .order_by(SbomDocument.received_at.desc()).limit(8)
    ))
    return d


def trend_svg_points(trend: list[dict], width: int = 560, height: int = 140, pad: int = 28) -> dict:
    """Pixel coordinates for the open-findings line, so the template draws plain SVG
    (the page's CSP allows no inline style or script)."""
    if not trend:
        return {"points": "", "dots": [], "ymax": 0, "width": width, "height": height}
    ymax = max(p["open"] for p in trend) or 1
    # Round the axis top up to a tidy number.
    step = 1
    for s in (1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 5000):
        if ymax / s <= 5:
            step = s
            break
    else:
        step = 10 ** len(str(ymax))
    top = -(-ymax // step) * step
    inner_w, inner_h = width - pad - 12, height - 2 * 14
    n = len(trend)
    dots = []
    for i, p in enumerate(trend):
        x = pad + (inner_w * i / (n - 1) if n > 1 else inner_w / 2)
        y = 14 + inner_h * (1 - p["open"] / top)
        dots.append({"x": round(x, 1), "y": round(y, 1), "open": p["open"], "at": p["at"]})
    ticks = [{"v": v, "y": round(14 + inner_h * (1 - v / top), 1)} for v in range(0, top + 1, step)]
    return {"points": " ".join(f"{q['x']},{q['y']}" for q in dots), "dots": dots, "ticks": ticks,
            "width": width, "height": height, "pad": pad, "base": 14 + inner_h}
