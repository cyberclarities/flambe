"""OSV.dev advisories. Full per-ecosystem all.zip on first load, then the
modified_id.csv change list (newest first) so each run stops at the last record we
already processed.

https://google.github.io/osv.dev/data/#data-dumps
"""

from __future__ import annotations

import csv
import io
import json
import logging
import tempfile
import zipfile
from collections.abc import Iterable, Iterator
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

import httpx
from cvss import CVSS3, CVSS4
from cvss.exceptions import CVSSError
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from .. import jobs
from ..config import get_settings
from ..models import FeedState, Package, Vulnerability, VulnAffected, utcnow
from ..purl import osv_package_name
from .http import client, download_to, get_bytes

log = logging.getLogger(__name__)

BATCH = 500


def _ts(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def _cvss_vector(severity: list) -> str | None:
    """The CVSS vector to rank on. v3 is preferred while the P2 threshold is a v3
    number; v4 is used when it is the only one."""
    best = None
    for s in severity or []:
        if not isinstance(s, dict):
            continue
        t = s.get("type", "")
        if t in ("CVSS_V4", "CVSS_V3") and isinstance(s.get("score"), str) and s["score"]:
            if best is None or t == "CVSS_V3":
                best = s["score"]
    return best


def cvss_base_score(vector: str | None) -> float | None:
    """Base score computed locally from the vector, so ranking needs no NVD call.
    A vector the library can't read gives None, never an error."""
    if not vector:
        return None
    try:
        if vector.startswith("CVSS:4."):
            return float(CVSS4(vector).scores()[0])
        if vector.startswith("CVSS:3."):
            return float(CVSS3(vector).scores()[0])
    except (CVSSError, ValueError, KeyError, IndexError):
        log.warning("unreadable CVSS vector %r", vector)
    return None


def record_to_rows(rec: dict) -> tuple[dict, list[dict]]:
    vid = rec["id"]
    aliases = [a for a in rec.get("aliases") or [] if isinstance(a, str)]
    cves = sorted({x for x in [vid, *aliases] if x.startswith("CVE-")})
    vector = _cvss_vector(rec.get("severity") or [])
    vuln = {
        "id": vid,
        "aliases": aliases,
        "cve_ids": cves,
        "summary": (rec.get("summary") or None),
        "details": (rec.get("details") or None),
        "severity": rec.get("severity") or [],
        "cvss_vector": vector,
        "cvss_score": cvss_base_score(vector),
        "published": _ts(rec.get("published")),
        "modified": _ts(rec.get("modified")),
        "withdrawn": _ts(rec.get("withdrawn")),
        "source": "osv",
        "fetched_at": utcnow(),
    }
    affected = []
    for a in rec.get("affected") or []:
        pkg = a.get("package") or {}
        eco, name = pkg.get("ecosystem"), pkg.get("name")
        if not eco or not name:
            continue
        ranges = [r for r in a.get("ranges") or [] if r.get("type") != "GIT"]
        fixed = sorted(
            {ev["fixed"] for r in ranges for ev in r.get("events") or [] if "fixed" in ev}
        )
        affected.append(
            {
                "vulnerability_id": vid,
                "ecosystem": eco,
                "package_name": osv_package_name(eco, name),
                "ranges": ranges,
                "versions": [str(v) for v in a.get("versions") or []],
                "fixed_versions": fixed,
            }
        )
    return vuln, affected


def upsert_records(session: Session, records: Iterable[dict]) -> set[tuple[str, str]]:
    """Write OSV records in batches. Returns the (ecosystem, name) pairs touched."""
    touched: set[tuple[str, str]] = set()
    batch: list[dict] = []

    def flush() -> None:
        if not batch:
            return
        vulns, affs = [], []
        seen: set[str] = set()
        for rec in batch:
            if rec["id"] in seen:
                continue
            seen.add(rec["id"])
            v, a = record_to_rows(rec)
            vulns.append(v)
            affs.extend(a)
        stmt = pg_insert(Vulnerability).values(vulns)
        cols = {c: getattr(stmt.excluded, c) for c in vulns[0] if c != "id"}
        session.execute(stmt.on_conflict_do_update(index_elements=[Vulnerability.id], set_=cols))
        session.execute(delete(VulnAffected).where(VulnAffected.vulnerability_id.in_(list(seen))))
        if affs:
            session.execute(pg_insert(VulnAffected).values(affs))
        touched.update((a["ecosystem"], a["package_name"]) for a in affs)
        batch.clear()

    for rec in records:
        if not isinstance(rec, dict) or not rec.get("id"):
            continue
        batch.append(rec)
        if len(batch) >= BATCH:
            flush()
    flush()
    session.flush()
    return touched


def _iter_zip(path: Path) -> Iterator[dict]:
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if not info.filename.endswith(".json") or info.file_size > 20 * 1024 * 1024:
                continue
            try:
                yield json.loads(zf.read(info))
            except (json.JSONDecodeError, UnicodeDecodeError):
                log.warning("skipping unreadable OSV record %s", info.filename)


def _state(session: Session, eco: str) -> FeedState:
    st = session.get(FeedState, f"osv:{eco}")
    if st is None:
        st = FeedState(key=f"osv:{eco}", value={})
        session.add(st)
    return st


def _queue_rematch(session: Session, touched: set[tuple[str, str]]) -> int:
    from ..matching import apps_holding

    apps = apps_holding(session, touched)
    for app_id in apps:
        jobs.enqueue(session, "rematch_app", {"app_id": app_id})
    return len(apps)


def load_ecosystem(session: Session, eco: str, c: httpx.Client | None = None) -> dict:
    base = get_settings().osv_base_url.rstrip("/")
    own = c is None
    c = c or client()
    started = utcnow()
    try:
        with tempfile.TemporaryDirectory() as td:
            path = download_to(c, f"{base}/{quote(eco)}/all.zip", Path(td) / "all.zip")
            touched = upsert_records(session, _iter_zip(path))
    finally:
        if own:
            c.close()
    st = _state(session, eco)
    # Anything modified after we started the download is picked up by the next sync.
    st.value = {"loaded": True, "last_modified": started.isoformat(), "loaded_at": utcnow().isoformat()}
    queued = _queue_rematch(session, touched)
    session.commit()
    return {"ecosystem": eco, "packages_touched": len(touched), "apps_queued": queued}


def sync_ecosystem(session: Session, eco: str, c: httpx.Client | None = None,
                   max_records: int = 20000) -> dict:
    st = _state(session, eco)
    if not st.value.get("loaded"):
        return load_ecosystem(session, eco, c)
    base = get_settings().osv_base_url.rstrip("/")
    since = _ts(st.value.get("last_modified"))
    own = c is None
    c = c or client()
    try:
        listing = get_bytes(c, f"{base}/{quote(eco)}/modified_id.csv").decode("utf-8", "replace")
        ids: list[tuple[datetime, str]] = []
        for row in csv.reader(io.StringIO(listing)):
            if len(row) < 2:
                continue
            ts = _ts(row[0])
            if ts is None:
                continue
            if since is not None and ts <= since:
                break  # sorted newest first: everything after this is already ours
            ids.append((ts, row[1].strip()))
            if len(ids) >= max_records:
                break
        records = []
        for _, vid in ids:
            try:
                records.append(json.loads(get_bytes(c, f"{base}/{quote(eco)}/{quote(vid)}.json")))
            except httpx.HTTPStatusError as e:
                if e.response.status_code == 404:
                    continue
                raise
    finally:
        if own:
            c.close()
    touched = upsert_records(session, records)
    if ids:
        st.value = {**st.value, "last_modified": max(t for t, _ in ids).isoformat(),
                    "synced_at": utcnow().isoformat()}
    queued = _queue_rematch(session, touched)
    session.commit()
    return {"ecosystem": eco, "records": len(records), "apps_queued": queued}


def tracked_ecosystems(session: Session) -> list[str]:
    held = set(session.scalars(select(Package.ecosystem).where(Package.ecosystem.is_not(None)).distinct()))
    loaded = {
        k.split(":", 1)[1]
        for k in session.scalars(select(FeedState.key).where(FeedState.key.like("osv:%")))
    }
    return sorted(held | loaded)


def sync_all(session: Session, c: httpx.Client | None = None) -> list[dict]:
    out = []
    for eco in tracked_ecosystems(session):
        try:
            out.append(sync_ecosystem(session, eco, c))
        except Exception as e:  # one bad ecosystem shouldn't stop the rest
            session.rollback()
            log.exception("OSV sync failed for %s", eco)
            out.append({"ecosystem": eco, "error": str(e)})
    return out
