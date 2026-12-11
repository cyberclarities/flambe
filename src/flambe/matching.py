"""Match an app's current SBOM against the local advisory tables, and keep findings current.

A finding's identity is (app, type, ecosystem, package name, vulnerability). The
installed version can change under it; when it moves out of the affected range the
finding closes with a reason, and if it moves back in, the same finding reopens.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from . import ranking
from .models import (
    App,
    CloseReason,
    EpssScore,
    Finding,
    FindingEvent,
    FindingStatus,
    FindingType,
    KevEntry,
    Package,
    SbomDocument,
    SbomPackage,
    Vulnerability,
    VulnAffected,
)
from .versions import UnparseableVersion, compare, is_affected, sort_versions

SYSTEM = "system"


@dataclass
class MatchResult:
    opened: list[int] = field(default_factory=list)
    reopened: list[int] = field(default_factory=list)
    closed: list[int] = field(default_factory=list)
    open_total: int = 0

    def as_dict(self) -> dict:
        return {
            "opened": len(self.opened),
            "reopened": len(self.reopened),
            "closed": len(self.closed),
            "open_total": self.open_total,
        }


def _now() -> datetime:
    return datetime.now(timezone.utc)


def current_packages(session: Session, app_id: int) -> list[Package]:
    return list(
        session.scalars(
            select(Package)
            .join(SbomPackage, SbomPackage.package_id == Package.id)
            .join(SbomDocument, SbomDocument.id == SbomPackage.sbom_id)
            .where(SbomDocument.app_id == app_id, SbomDocument.is_current.is_(True))
        )
    )


def _relevant_fixes(eco: str, installed: str, fixed: list[str]) -> list[str]:
    out = []
    for f in fixed:
        try:
            if compare(eco, f, installed) > 0:
                out.append(f)
        except (UnparseableVersion, TypeError):
            out.append(f)
    return sort_versions(eco, sorted(set(out)))


def kev_map(session: Session, cve_ids: set[str]) -> dict[str, KevEntry]:
    if not cve_ids:
        return {}
    rows = session.scalars(select(KevEntry).where(KevEntry.cve_id.in_(cve_ids)))
    return {r.cve_id: r for r in rows}


def epss_map(session: Session, cve_ids: set[str]) -> dict[str, float]:
    """Latest EPSS percentile per CVE (the table holds one day, but stay safe if not)."""
    out: dict[str, float] = {}
    ids = list(cve_ids)
    for i in range(0, len(ids), 5000):
        for cve, pct in session.execute(
            select(EpssScore.cve_id, EpssScore.percentile)
            .where(EpssScore.cve_id.in_(ids[i : i + 5000]))
            .order_by(EpssScore.score_date)
        ):
            out[cve] = pct
    return out


def _epss_for(v: Vulnerability, epss: dict[str, float]) -> float | None:
    """One advisory can carry several CVEs; rank on the most likely to be exploited."""
    vals = [epss[c] for c in (v.cve_ids or []) if c in epss]
    return max(vals) if vals else None


def _kev_for(v: Vulnerability, kevs: dict[str, KevEntry]) -> KevEntry | None:
    hits = [kevs[c] for c in (v.cve_ids or []) if c in kevs]
    if not hits:
        return None
    return min(hits, key=lambda k: (k.due_date is None, k.due_date))


def _event(session: Session, f: Finding, old: str | None, new: str | None, actor: str, reason: str) -> None:
    session.add(FindingEvent(finding=f, old_status=old, new_status=new, actor=actor, reason=reason))


def _id_rank(vid: str) -> tuple:
    # Design doc: primary id is GHSA, then the ecosystem's own (PYSEC, RUSTSEC, GO...), then CVE.
    if vid.startswith("GHSA-"):
        return (0, vid)
    if vid.startswith("CVE-"):
        return (2, vid)
    return (1, vid)


def _collapse_aliases(
    hits: dict[tuple[str, str, str], tuple[Package, Vulnerability, list[str]]],
    existing: dict[tuple[str, str, str | None], Finding],
) -> tuple[dict, dict[tuple[str, str, str], str]]:
    """OSV publishes the same flaw under several ids (GHSA-x and PYSEC-y, aliasing each
    other). Collapse each alias group for a package into one finding. An id that already
    has a finding wins, so triage history stays put; otherwise GHSA is preferred.
    Returns the collapsed hits and, for each dropped id, the id it was folded into."""
    by_pkg: dict[tuple[str, str], list[str]] = defaultdict(list)
    for eco, name, vid in hits:
        by_pkg[(eco, name)].append(vid)
    out: dict = {}
    alias_of: dict[tuple[str, str, str], str] = {}
    for (eco, name), vids in by_pkg.items():
        parent = {v: v for v in vids}

        def find(x: str) -> str:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        names: dict[str, str] = {}
        for vid in vids:
            v = hits[(eco, name, vid)][1]
            for ident in {vid, *(v.aliases or [])}:
                if ident in names:
                    parent[find(vid)] = find(names[ident])
                else:
                    names[ident] = vid
        groups: dict[str, list[str]] = defaultdict(list)
        for vid in vids:
            groups[find(vid)].append(vid)
        for members in groups.values():
            def rank(vid: str) -> tuple:
                f = existing.get((eco, name, vid))
                has = 0 if f is not None and f.status != FindingStatus.closed else (1 if f is not None else 2)
                return (has, *_id_rank(vid))

            members.sort(key=rank)
            keep = members[0]
            pkg, vuln, fixes = hits[(eco, name, keep)]
            merged = set(fixes)
            for other in members[1:]:
                merged |= set(hits[(eco, name, other)][2])
                alias_of[(eco, name, other)] = keep
            out[(eco, name, keep)] = (pkg, vuln, sort_versions(eco, sorted(merged)))
    return out, alias_of


def match_app(session: Session, app: App, actor: str = SYSTEM) -> MatchResult:
    """Recompute vulnerable findings for one app from its current SBOM."""
    now = _now()
    result = MatchResult()
    pkgs = [p for p in current_packages(session, app.id) if p.ecosystem and not p.unresolved and p.version]
    by_key: dict[tuple[str, str], list[Package]] = defaultdict(list)
    for p in pkgs:
        by_key[(p.ecosystem, p.name)].append(p)

    affected_rows: list[tuple[VulnAffected, Vulnerability]] = []
    keys = list(by_key.keys())
    for i in range(0, len(keys), 500):
        chunk = keys[i : i + 500]
        affected_rows.extend(
            session.execute(
                select(VulnAffected, Vulnerability)
                .join(Vulnerability, Vulnerability.id == VulnAffected.vulnerability_id)
                .where(tuple_(VulnAffected.ecosystem, VulnAffected.package_name).in_(chunk))
                .where(Vulnerability.withdrawn.is_(None))
            ).all()
        )

    hits: dict[tuple[str, str, str], tuple[Package, Vulnerability, list[str]]] = {}
    for aff, vuln in affected_rows:
        for p in by_key[(aff.ecosystem, aff.package_name)]:
            if is_affected(aff.ecosystem, p.version, aff.ranges, aff.versions):
                key = (aff.ecosystem, aff.package_name, vuln.id)
                fixes = _relevant_fixes(aff.ecosystem, p.version or "", aff.fixed_versions or [])
                prev = hits.get(key)
                if prev is None:
                    hits[key] = (p, vuln, fixes)
                else:
                    # Same package at two versions in one SBOM: keep the lower one,
                    # since it is the one furthest from a fix.
                    try:
                        if compare(aff.ecosystem, p.version or "", prev[0].version or "") < 0:
                            hits[key] = (p, vuln, sorted(set(prev[2]) | set(fixes)))
                    except (UnparseableVersion, TypeError):
                        pass

    existing = {
        (f.ecosystem, f.package_name, f.vulnerability_id): f
        for f in session.scalars(
            select(Finding).where(Finding.app_id == app.id, Finding.type == FindingType.vulnerable)
        )
    }
    hits, alias_of = _collapse_aliases(hits, existing)

    all_cves = {c for _, v, _ in hits.values() for c in (v.cve_ids or [])}
    kevs = kev_map(session, all_cves)
    epss = epss_map(session, all_cves)
    thresholds = ranking.load_thresholds(session)

    for key, (pkg, vuln, fixes) in hits.items():
        kev = _kev_for(vuln, kevs)
        pct = _epss_for(vuln, epss)
        prio, reason = ranking.priority(
            ranking.Facts(
                kev=kev is not None,
                epss_percentile=pct,
                cvss_score=vuln.cvss_score,
                has_fix=bool(fixes),
                internet_facing=app.internet_facing,
            ),
            thresholds,
        )
        f = existing.get(key)
        if f is None:
            f = Finding(
                app_id=app.id,
                type=FindingType.vulnerable,
                ecosystem=key[0],
                package_name=key[1],
                vulnerability_id=vuln.id,
                package_id=pkg.id,
                fixed_versions=fixes,
                kev=kev is not None,
                kev_due_date=kev.due_date if kev else None,
                epss_percentile=pct,
                priority=prio,
                priority_reason=reason,
                status=FindingStatus.open,
                first_seen=now,
                last_seen=now,
                last_changed=now,
            )
            session.add(f)
            session.flush()
            _event(session, f, None, FindingStatus.open.value, actor, f"Found {pkg.purl} affected by {vuln.id}")
            result.opened.append(f.id)
            continue

        changed = False
        if f.package_id != pkg.id:
            f.package_id = pkg.id
            changed = True
        if f.fixed_versions != fixes:
            f.fixed_versions = fixes
        if f.kev != (kev is not None) or f.priority != prio:
            changed = True
        f.kev = kev is not None
        f.kev_due_date = kev.due_date if kev else None
        f.epss_percentile = pct
        f.priority, f.priority_reason = prio, reason
        f.last_seen = now
        if f.status == FindingStatus.closed:
            old = f.status.value
            f.status = FindingStatus.open
            f.close_reason = None
            changed = True
            _event(session, f, old, f.status.value, actor, f"Reopened: {pkg.purl} is affected again")
            result.reopened.append(f.id)
        if changed:
            f.last_changed = now

    present = set(by_key.keys())
    for key, f in existing.items():
        if key in hits or f.status == FindingStatus.closed:
            continue
        vuln = session.get(Vulnerability, f.vulnerability_id) if f.vulnerability_id else None
        if key in alias_of:
            why = CloseReason.duplicate_alias
        elif vuln is not None and vuln.withdrawn is not None:
            why = CloseReason.advisory_withdrawn
        elif (f.ecosystem, f.package_name) not in present:
            why = CloseReason.package_removed
        else:
            why = CloseReason.fixed_in_new_sbom
        old = f.status.value
        f.status = FindingStatus.closed
        f.close_reason = why.value
        f.last_changed = now
        note = f"Closed: {why.value.replace('_', ' ')}"
        if why == CloseReason.duplicate_alias:
            note += f"; tracked as {alias_of[key]}"
        _event(session, f, old, f.status.value, actor, note)
        result.closed.append(f.id)

    session.flush()
    result.open_total = (
        session.query(Finding)
        .filter(Finding.app_id == app.id, Finding.status == FindingStatus.open)
        .count()
    )
    return result


def apps_holding(session: Session, pairs: set[tuple[str, str]]) -> list[int]:
    """App ids whose current SBOM includes any (ecosystem, name) in `pairs`."""
    if not pairs:
        return []
    ids: set[int] = set()
    plist = list(pairs)
    for i in range(0, len(plist), 500):
        ids.update(
            session.scalars(
                select(SbomDocument.app_id)
                .join(SbomPackage, SbomPackage.sbom_id == SbomDocument.id)
                .join(Package, Package.id == SbomPackage.package_id)
                .where(SbomDocument.is_current.is_(True))
                .where(tuple_(Package.ecosystem, Package.name).in_(plist[i : i + 500]))
                .distinct()
            )
        )
    return sorted(ids)


def rerank_open(session: Session) -> int:
    """Refresh KEV, EPSS and priority on every open or accepted vulnerable finding.
    Run after a KEV or EPSS refresh, and after `flambe-admin rescore`. Returns how many findings changed priority."""
    now = _now()
    thresholds = ranking.load_thresholds(session)
    rows = session.execute(
        select(Finding, Vulnerability, App)
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .join(App, App.id == Finding.app_id)
        .where(Finding.status.in_([FindingStatus.open, FindingStatus.risk_accepted]))
    ).all()
    cves = {c for _, v, _ in rows for c in (v.cve_ids or [])}
    kevs = kev_map(session, cves)
    epss = epss_map(session, cves)
    changed = 0
    for f, v, app in rows:
        kev = _kev_for(v, kevs)
        pct = _epss_for(v, epss)
        prio, reason = ranking.priority(
            ranking.Facts(
                kev=kev is not None,
                epss_percentile=pct,
                cvss_score=v.cvss_score,
                has_fix=bool(f.fixed_versions),
                internet_facing=app.internet_facing,
            ),
            thresholds,
        )
        if prio != f.priority or f.kev != (kev is not None):
            changed += 1
            f.last_changed = now
            _event(session, f, f.status.value, f.status.value, SYSTEM, f"Re-ranked P{f.priority} to P{prio}: {reason}")
        f.kev = kev is not None
        f.kev_due_date = kev.due_date if kev else None
        f.epss_percentile = pct
        f.priority, f.priority_reason = prio, reason
    session.flush()
    return changed
