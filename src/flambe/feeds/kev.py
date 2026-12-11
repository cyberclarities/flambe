"""CISA Known Exploited Vulnerabilities catalog. Download the JSON feed, replace the table."""

from __future__ import annotations

import json
from datetime import date

import httpx
from sqlalchemy import delete
from sqlalchemy.orm import Session

from .. import matching
from ..config import get_settings
from ..models import FeedState, KevEntry, utcnow
from .http import client, get_bytes


def _d(s: str | None) -> date | None:
    try:
        return date.fromisoformat(s) if s else None
    except ValueError:
        return None


def parse(data: bytes) -> list[KevEntry]:
    doc = json.loads(data)
    vulns = doc.get("vulnerabilities")
    if not isinstance(vulns, list) or not vulns:
        raise ValueError("KEV feed has no vulnerabilities; refusing to empty the table")
    out: dict[str, KevEntry] = {}
    for v in vulns:
        cve = str(v.get("cveID", "")).strip().upper()
        if not cve.startswith("CVE-"):
            continue
        out[cve] = KevEntry(
            cve_id=cve,
            vendor=v.get("vendorProject"),
            product=v.get("product"),
            name=v.get("vulnerabilityName"),
            date_added=_d(v.get("dateAdded")),
            due_date=_d(v.get("dueDate")),
            known_ransomware=str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
        )
    return list(out.values())


def sync(session: Session, c: httpx.Client | None = None) -> dict:
    url = get_settings().kev_url
    own = c is None
    c = c or client()
    try:
        entries = parse(get_bytes(c, url))
    finally:
        if own:
            c.close()
    session.execute(delete(KevEntry))
    session.add_all(entries)
    session.flush()
    reranked = matching.rerank_open(session)
    st = session.get(FeedState, "kev") or FeedState(key="kev")
    st.value = {"count": len(entries), "synced_at": utcnow().isoformat()}
    session.merge(st)
    session.commit()
    return {"kev_entries": len(entries), "reranked": reranked}
