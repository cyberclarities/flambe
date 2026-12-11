"""Read-side queries shared by the API and the web UI, so both answer the same way."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import Select, and_, any_, func, literal, or_, select
from sqlalchemy.orm import Session, joinedload

from . import purl as purlmod
from .models import (
    App,
    Finding,
    FindingStatus,
    FindingType,
    KevEntry,
    Package,
    SbomDocument,
    SbomPackage,
    Vulnerability,
    VulnAffected,
)

VULN_ID = re.compile(r"^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|[A-Z][A-Z0-9]+-[\w.:-]+)$", re.I)


@dataclass
class FindingFilter:
    app: str | None = None
    owner: str | None = None
    kev: bool | None = None
    min_priority: int | None = None  # 1 = P1 only, 2 = P1 and P2, ...
    priority: int | None = None  # exactly this priority
    status: str | None = "open"
    type: str | None = None
    q: str | None = None
    min_age_days: int | None = None  # open at least this many days (from first seen)
    max_age_days: int | None = None
    limit: int = 200
    offset: int = 0


def findings_query(f: FindingFilter) -> Select:
    stmt = (
        select(Finding)
        .join(App, App.id == Finding.app_id)
        .join(Package, Package.id == Finding.package_id)
        .options(joinedload(Finding.app), joinedload(Finding.package), joinedload(Finding.vulnerability))
    )
    if f.app:
        stmt = stmt.where(App.slug == f.app)
    if f.owner:
        like = f"%{f.owner}%"
        stmt = stmt.where(or_(App.owner_team.ilike(like), App.owner_email.ilike(like)))
    if f.kev is not None:
        stmt = stmt.where(Finding.kev.is_(f.kev))
    if f.min_priority:
        stmt = stmt.where(Finding.priority <= f.min_priority)
    if f.priority:
        stmt = stmt.where(Finding.priority == f.priority)
    if f.status and f.status != "all":
        stmt = stmt.where(Finding.status == FindingStatus(f.status))
    if f.type:
        stmt = stmt.where(Finding.type == FindingType(f.type))
    if f.q:
        like = f"%{f.q}%"
        stmt = stmt.where(
            or_(Finding.package_name.ilike(like), Finding.vulnerability_id.ilike(like), App.name.ilike(like))
        )
    if f.min_age_days is not None or f.max_age_days is not None:
        now = datetime.now(timezone.utc)
        if f.min_age_days is not None:
            stmt = stmt.where(Finding.first_seen <= now - timedelta(days=f.min_age_days))
        if f.max_age_days is not None:
            stmt = stmt.where(Finding.first_seen > now - timedelta(days=f.max_age_days + 1))
    return stmt.order_by(
        Finding.priority, Finding.kev.desc(), Finding.kev_due_date.nulls_last(), Finding.first_seen, Finding.id
    )


def list_findings(db: Session, f: FindingFilter) -> tuple[list[Finding], int]:
    base = findings_query(f)
    total = db.scalar(select(func.count()).select_from(base.order_by(None).subquery()))
    rows = list(db.scalars(base.limit(f.limit).offset(f.offset)).unique())
    return rows, int(total or 0)


def kev_open_count(db: Session, app_id: int | None = None) -> int:
    stmt = select(func.count(Finding.id)).where(Finding.status == FindingStatus.open, Finding.kev.is_(True))
    if app_id is not None:
        stmt = stmt.where(Finding.app_id == app_id)
    return int(db.scalar(stmt) or 0)


def app_summaries(db: Session) -> list[dict]:
    counts = dict(
        db.execute(
            select(Finding.app_id, func.count(Finding.id))
            .where(Finding.status == FindingStatus.open)
            .group_by(Finding.app_id)
        ).all()
    )
    kevs = dict(
        db.execute(
            select(Finding.app_id, func.count(Finding.id))
            .where(Finding.status == FindingStatus.open, Finding.kev.is_(True))
            .group_by(Finding.app_id)
        ).all()
    )
    worst = dict(
        db.execute(
            select(Finding.app_id, func.min(Finding.priority))
            .where(Finding.status == FindingStatus.open)
            .group_by(Finding.app_id)
        ).all()
    )
    out = []
    for app in db.scalars(select(App).order_by(App.name)):
        out.append(
            {
                "app": app,
                "open": counts.get(app.id, 0),
                "kev": kevs.get(app.id, 0),
                "worst": worst.get(app.id),
            }
        )
    return out


def app_to_dict(app: App) -> dict:
    return {
        "slug": app.slug,
        "name": app.name,
        "owner_team": app.owner_team,
        "owner_email": app.owner_email,
        "criticality": app.criticality,
        "internet_facing": app.internet_facing,
        "source": app.source.value,
        "expected_refresh_days": app.expected_refresh_days,
        "last_sbom_at": app.last_sbom_at.isoformat() if app.last_sbom_at else None,
    }


def finding_to_dict(f: Finding, base_url: str = "") -> dict:
    v = f.vulnerability
    return {
        "id": f.id,
        "app": f.app.slug,
        "app_name": f.app.name,
        "owner_team": f.app.owner_team,
        "type": f.type.value,
        "ecosystem": f.ecosystem,
        "package": f.package_name,
        "installed_version": f.package.version,
        "purl": f.package.purl,
        "vulnerability": f.vulnerability_id,
        "aliases": list(v.aliases) if v else [],
        "cves": list(v.cve_ids) if v else [],
        "summary": v.summary if v else None,
        "fixed_versions": f.fixed_versions or [],
        "kev": f.kev,
        "kev_due_date": f.kev_due_date.isoformat() if f.kev_due_date else None,
        "epss_percentile": f.epss_percentile,
        "priority": f"P{f.priority}",
        "priority_reason": f.priority_reason,
        "status": f.status.value,
        "close_reason": f.close_reason,
        "first_seen": f.first_seen.isoformat(),
        "last_seen": f.last_seen.isoformat(),
        "last_changed": f.last_changed.isoformat(),
        "link": f"{base_url.rstrip('/')}/findings/{f.id}" if base_url else f"/findings/{f.id}",
    }


# ------------------------------------------------------------------ "who has it"


@dataclass
class SearchHit:
    app: App
    package: Package
    findings: list[Finding]


@dataclass
class SearchResult:
    kind: str  # "vulnerability" | "purl" | "name" | "empty"
    query: str
    vulnerabilities: list[Vulnerability]
    kev: list[KevEntry]
    hits: list[SearchHit]
    note: str | None = None


def _current_holders(db: Session, pkg_filter) -> list[tuple[App, Package]]:
    return list(
        db.execute(
            select(App, Package)
            .join(SbomDocument, and_(SbomDocument.app_id == App.id, SbomDocument.is_current.is_(True)))
            .join(SbomPackage, SbomPackage.sbom_id == SbomDocument.id)
            .join(Package, Package.id == SbomPackage.package_id)
            .where(pkg_filter)
            .order_by(App.name, Package.name, Package.version)
            .limit(1000)
        ).all()
    )


def _open_findings_for(db: Session, app_ids: set[int], vuln_ids: set[str] | None = None,
                       pairs: set[tuple[str, str]] | None = None) -> dict[tuple[int, int], list[Finding]]:
    if not app_ids:
        return {}
    stmt = select(Finding).where(
        Finding.app_id.in_(app_ids), Finding.status.in_([FindingStatus.open, FindingStatus.risk_accepted])
    ).options(joinedload(Finding.vulnerability))
    if vuln_ids is not None:
        stmt = stmt.where(Finding.vulnerability_id.in_(vuln_ids))
    out: dict[tuple[int, int], list[Finding]] = {}
    for f in db.scalars(stmt).unique():
        if pairs is not None and (f.ecosystem, f.package_name) not in pairs:
            continue
        out.setdefault((f.app_id, f.package_id), []).append(f)
    return out


def search(db: Session, q: str) -> SearchResult:
    q = (q or "").strip()
    if not q:
        return SearchResult("empty", q, [], [], [])

    if q.lower().startswith("pkg:"):
        try:
            p = purlmod.parse(q)
        except purlmod.PurlError as e:
            return SearchResult("purl", q, [], [], [], note=str(e))
        eco, name = purlmod.osv_identity(p)
        cond = and_(Package.ecosystem == eco, Package.name == name) if eco else Package.purl.like(
            purlmod.to_string(purlmod.Purl(p.type, p.namespace, p.name, None)) + "%"
        )
        if p.version:
            cond = and_(cond, Package.version == p.version)
        holders = _current_holders(db, cond)
        fmap = _open_findings_for(db, {a.id for a, _ in holders})
        hits = [SearchHit(a, pk, fmap.get((a.id, pk.id), [])) for a, pk in holders]
        return SearchResult("purl", q, [], [], hits)

    if VULN_ID.match(q) and ("-" in q):
        qu = q.upper() if not q.upper().startswith("GHSA") else "GHSA" + q[4:].lower()
        vulns = list(
            db.scalars(
                select(Vulnerability).where(
                    or_(Vulnerability.id == qu, Vulnerability.id == q, literal(qu) == any_(Vulnerability.aliases),
                        literal(q) == any_(Vulnerability.aliases))
                ).options(joinedload(Vulnerability.affected))
            ).unique()
        )
        kev = list(db.scalars(select(KevEntry).where(KevEntry.cve_id == qu)))
        if vulns:
            pairs = {(a.ecosystem, a.package_name) for v in vulns for a in v.affected}
            vids = {v.id for v in vulns}
            fmap = _open_findings_for(db, set(db.scalars(select(App.id))), vids, pairs)
            hits = []
            for (app_id, pkg_id), fs in fmap.items():
                hits.append(SearchHit(db.get(App, app_id), db.get(Package, pkg_id), fs))
            hits.sort(key=lambda h: (min(f.priority for f in h.findings), h.app.name))
            return SearchResult("vulnerability", q, vulns, kev, hits)
        note = (
            "No advisory with that id is in the local copy of OSV yet. If it was published "
            "in the last hour, the next sync will pick it up."
        )
        return SearchResult("vulnerability", q, [], kev, [], note=note)

    like = f"%{q.lower()}%"
    holders = _current_holders(db, func.lower(Package.name).like(like))
    fmap = _open_findings_for(db, {a.id for a, _ in holders})
    hits = [SearchHit(a, pk, fmap.get((a.id, pk.id), [])) for a, pk in holders]
    return SearchResult("name", q, [], [], hits)


def search_to_dict(r: SearchResult) -> dict:
    return {
        "kind": r.kind,
        "query": r.query,
        "note": r.note,
        "vulnerabilities": [
            {"id": v.id, "aliases": list(v.aliases), "summary": v.summary,
             "withdrawn": v.withdrawn.isoformat() if v.withdrawn else None}
            for v in r.vulnerabilities
        ],
        "kev": [{"cve": k.cve_id, "due_date": k.due_date.isoformat() if k.due_date else None,
                 "known_ransomware": k.known_ransomware} for k in r.kev],
        "hits": [
            {
                "app": h.app.slug,
                "app_name": h.app.name,
                "purl": h.package.purl,
                "version": h.package.version,
                "findings": [
                    {"id": f.id, "vulnerability": f.vulnerability_id, "priority": f"P{f.priority}",
                     "kev": f.kev, "status": f.status.value, "fixed_versions": f.fixed_versions}
                    for f in h.findings
                ],
            }
            for h in r.hits
        ],
    }
