"""FIRST EPSS scores: the daily bulk file, loaded whole into `epss_score`.

FIRST publishes one gzip CSV a day (cve, epss, percentile) with a `#model_version:...,
score_date:...` comment line first, and asks that the API be used for lookups, not bulk
pulls. https://www.first.org/epss/data

Only the latest day is kept. A model change shifts every percentile, so the model
version is recorded and a change is logged, which explains a wave of re-ranks.
"""

from __future__ import annotations

import csv
import gzip
import io
import logging
import re
import tempfile
from datetime import date
from pathlib import Path

import httpx
from sqlalchemy import delete, insert
from sqlalchemy.orm import Session

from .. import matching
from ..config import get_settings
from ..models import EpssScore, FeedState, utcnow
from .http import client, download_to

log = logging.getLogger(__name__)

CHUNK = 10000
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _header(line: str) -> dict[str, str]:
    """`#model_version:v2025.03.14,score_date:2025-03-16T00:00:00+0000` -> dict."""
    out: dict[str, str] = {}
    for part in line.lstrip("#").strip().split(","):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def _score_date(meta: dict[str, str]) -> date | None:
    raw = meta.get("score_date", "")[:10]
    try:
        return date.fromisoformat(raw)
    except ValueError:
        return None


def parse(fh: io.TextIOBase) -> tuple[dict[str, str], list[dict]]:
    """Read the CSV text. Returns (header metadata, rows). Bad rows are skipped;
    a file with no scores at all is refused so the table is never emptied by mistake."""
    meta: dict[str, str] = {}
    first = fh.readline()
    if first.startswith("#"):
        meta = _header(first)
    else:
        fh = io.StringIO(first + fh.read())
    rows: list[dict] = []
    for rec in csv.DictReader(fh):
        cve = (rec.get("cve") or "").strip().upper()
        if not _CVE.match(cve):
            continue
        try:
            score, pct = float(rec["epss"]), float(rec["percentile"])
        except (KeyError, TypeError, ValueError):
            continue
        if not (0.0 <= score <= 1.0 and 0.0 <= pct <= 1.0):
            continue
        rows.append({"cve_id": cve, "score": score, "percentile": pct})
    if not rows:
        raise ValueError("EPSS file has no scores; refusing to empty the table")
    return meta, rows


def sync(session: Session, c: httpx.Client | None = None) -> dict:
    url = get_settings().epss_url
    own = c is None
    c = c or client()
    try:
        with tempfile.TemporaryDirectory() as td:
            path = download_to(c, url, Path(td) / "epss.csv.gz")
            with gzip.open(path, "rt", encoding="utf-8", newline="") as fh:
                meta, rows = parse(fh)
    finally:
        if own:
            c.close()

    day = _score_date(meta) or utcnow().date()
    for r in rows:
        r["score_date"] = day
    session.execute(delete(EpssScore))
    for i in range(0, len(rows), CHUNK):
        session.execute(insert(EpssScore), rows[i : i + CHUNK])
    session.flush()

    st = session.get(FeedState, "epss") or FeedState(key="epss", value={})
    model = meta.get("model_version")
    previous = (st.value or {}).get("model_version")
    if previous and model and previous != model:
        log.warning("EPSS model changed from %s to %s; percentiles shift, expect re-ranks", previous, model)
    reranked = matching.rerank_open(session)
    st.value = {"count": len(rows), "model_version": model, "score_date": day.isoformat(),
                "synced_at": utcnow().isoformat(),
                **({"model_changed_from": previous} if previous and model and previous != model else {})}
    session.merge(st)
    session.commit()
    return {"epss_scores": len(rows), "score_date": day.isoformat(), "model_version": model,
            "reranked": reranked}
