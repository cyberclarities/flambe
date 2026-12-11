"""The one ingest pipeline every SBOM goes through (design doc section 6).

Receive -> Deduplicate -> Validate -> Store -> Normalize -> Match -> Diff.
Notify (service desk email) arrives in Phase 2.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from . import audit, jobs, matching, spdx
from .config import get_settings
from .models import App, FeedState, Finding, FindingStatus, Package, SbomDocument, SbomPackage
from .versions import UnparseableVersion, compare


class IngestError(ValueError):
    """Rejected upload; the message is safe to show to the uploader."""

    def __init__(self, message: str, status_code: int = 422):
        super().__init__(message)
        self.status_code = status_code


@dataclass
class IngestResult:
    sbom_id: int
    duplicate: bool
    package_count: int
    unresolved_count: int
    diff: dict
    findings: dict
    new_ecosystems: list[str]
    open_by_priority: dict[str, int]
    open_kev: int

    def as_dict(self) -> dict:
        return {
            "sbom_id": self.sbom_id,
            "duplicate": self.duplicate,
            "package_count": self.package_count,
            "unresolved_count": self.unresolved_count,
            "diff": self.diff,
            "findings": self.findings,
            "new_ecosystems": self.new_ecosystems,
            "open_by_priority": self.open_by_priority,
            "open_kev": self.open_kev,
        }


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _upsert_packages(session: Session, parsed: spdx.ParsedSbom) -> dict[str, int]:
    rows = [
        {
            "purl": p.purl,
            "purl_type": p.purl_type,
            "ecosystem": p.ecosystem,
            "name": p.osv_name,
            "version": p.version,
            "unresolved": p.unresolved,
        }
        for p in parsed.packages
    ]
    ids: dict[str, int] = {}
    for i in range(0, len(rows), 1000):
        chunk = rows[i : i + 1000]
        stmt = pg_insert(Package).values(chunk)
        stmt = stmt.on_conflict_do_update(
            index_elements=[Package.purl], set_={"purl": stmt.excluded.purl}
        ).returning(Package.id, Package.purl)
        for pid, purl in session.execute(stmt):
            ids[purl] = pid
    return ids


def _diff(session: Session, prior: SbomDocument | None, parsed: spdx.ParsedSbom) -> dict:
    if prior is None:
        return {"first_version": True, "added": len(parsed.packages), "removed": 0, "changed": 0,
                "added_list": [], "removed_list": [], "changed_list": []}
    old = {
        (p.ecosystem or p.purl_type, p.name): p.version
        for p in session.scalars(
            select(Package).join(SbomPackage).where(SbomPackage.sbom_id == prior.id)
        )
    }
    new = {(p.ecosystem or p.purl_type, p.osv_name): p.version for p in parsed.packages}
    added = sorted(k for k in new if k not in old)
    removed = sorted(k for k in old if k not in new)
    changed = []
    for k in sorted(set(old) & set(new)):
        if old[k] != new[k]:
            direction = "changed"
            try:
                c = compare(k[0] or "", new[k] or "", old[k] or "")
                direction = "upgraded" if c > 0 else ("downgraded" if c < 0 else "changed")
            except (UnparseableVersion, TypeError):
                pass
            changed.append({"ecosystem": k[0], "name": k[1], "from": old[k], "to": new[k], "direction": direction})
    cap = 200  # keep the stored summary small; the full diff is recomputable from the two SBOMs
    return {
        "first_version": False,
        "added": len(added),
        "removed": len(removed),
        "changed": len(changed),
        "added_list": [{"ecosystem": e, "name": n, "version": new[(e, n)]} for e, n in added[:cap]],
        "removed_list": [{"ecosystem": e, "name": n, "version": old[(e, n)]} for e, n in removed[:cap]],
        "changed_list": changed[:cap],
    }


def open_counts(session: Session, app_id: int) -> tuple[dict[str, int], int]:
    """The app's open findings by priority, and how many are on KEV, as they stand
    after this upload. CI gates on these, so a duplicate upload reports them too."""
    by_p = {f"P{n}": 0 for n in (1, 2, 3, 4)}
    rows = session.execute(
        select(Finding.priority, func.count(Finding.id))
        .where(Finding.app_id == app_id, Finding.status == FindingStatus.open)
        .group_by(Finding.priority)
    )
    for prio, n in rows:
        by_p[f"P{prio}"] = n
    kev = session.scalar(
        select(func.count(Finding.id)).where(
            Finding.app_id == app_id, Finding.status == FindingStatus.open, Finding.kev.is_(True)
        )
    )
    return by_p, int(kev or 0)


def _ecosystems_not_loaded(session: Session, ecosystems: set[str]) -> list[str]:
    out = []
    for eco in sorted(ecosystems):
        st = session.get(FeedState, f"osv:{eco}")
        if st is None or not st.value.get("loaded"):
            out.append(eco)
    return out


def ingest(
    session: Session,
    app: App,
    data: bytes,
    uploaded_by: str,
    source_ip: str | None = None,
) -> IngestResult:
    settings = get_settings()

    # Receive
    limit = settings.max_sbom_mb * 1024 * 1024
    if len(data) > limit:
        raise IngestError(f"The file is {len(data) / 1048576:.1f} MB; the limit is {settings.max_sbom_mb} MB.", 413)
    if not data:
        raise IngestError("The file is empty.")
    digest = hashlib.sha256(data).hexdigest()

    # Deduplicate against the current version
    current = session.scalars(
        select(SbomDocument)
        .where(SbomDocument.app_id == app.id, SbomDocument.is_current.is_(True))
        .with_for_update()
    ).first()
    if current is not None and current.sha256 == digest:
        now = _now()
        current.last_confirmed_at = now
        current.confirm_count += 1
        app.last_sbom_at = now
        audit.record(session, uploaded_by, "sbom.confirmed", f"app:{app.slug}", source_ip,
                     sbom_id=current.id, sha256=digest)
        by_p, kev = open_counts(session, app.id)
        session.commit()
        return IngestResult(current.id, True, current.package_count, current.unresolved_count,
                            {"unchanged": True}, {}, [], by_p, kev)

    # Validate (never store half a document)
    try:
        parsed = spdx.parse(data, max_depth=settings.max_json_depth)
    except spdx.SpdxError as e:
        audit.record(session, uploaded_by, "sbom.rejected", f"app:{app.slug}", source_ip,
                     reason=str(e), sha256=digest)
        session.commit()
        raise IngestError(str(e)) from e

    # Store
    diff = _diff(session, current, parsed)
    if current is not None:
        current.is_current = False
        session.flush()
    doc = SbomDocument(
        app_id=app.id,
        spdx_version=parsed.spdx_version,
        spdx_namespace=parsed.namespace,
        doc_name=parsed.name,
        creators=parsed.creators,
        created_time=parsed.created,
        sha256=digest,
        size_bytes=len(data),
        supersedes_id=current.id if current else None,
        is_current=True,
        uploaded_by=uploaded_by,
        package_count=len(parsed.packages),
        unresolved_count=parsed.unresolved_count,
        diff=diff,
        raw=parsed.raw,
        raw_bytes=data,
    )
    session.add(doc)
    session.flush()

    # Normalize
    ids = _upsert_packages(session, parsed)
    session.add_all(
        SbomPackage(
            sbom_id=doc.id,
            package_id=ids[p.purl],
            spdx_id=p.spdx_id,
            direct=p.direct,
            license_declared=p.license_declared,
        )
        for p in parsed.packages
    )
    app.last_sbom_at = _now()
    session.flush()

    # Match
    result = matching.match_app(session, app, actor=uploaded_by)

    # New ecosystem? Ask the worker to load its advisories, then re-match this app.
    ecosystems = {p.ecosystem for p in parsed.packages if p.ecosystem}
    missing = _ecosystems_not_loaded(session, ecosystems)
    for eco in missing:
        jobs.enqueue(session, "osv_load_ecosystem", {"ecosystem": eco})

    audit.record(session, uploaded_by, "sbom.ingested", f"app:{app.slug}", source_ip,
                 sbom_id=doc.id, sha256=digest, packages=len(parsed.packages),
                 findings=result.as_dict())
    by_p, kev = open_counts(session, app.id)
    session.commit()
    return IngestResult(doc.id, False, doc.package_count, doc.unresolved_count, diff,
                        result.as_dict(), missing, by_p, kev)
