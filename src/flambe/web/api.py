"""REST API under /api/v1. The web UI, the CLI and (Phase 2) Skerry are all clients of
the same data, so anything an analyst sees on screen a developer can script."""

from __future__ import annotations

import csv
import io
import re
from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from .. import audit, queries, triage
from ..config import get_settings
from ..db import get_db
from ..ingest import IngestError, ingest
from ..models import App, AppSource, Finding, FindingStatus, Package, SbomDocument, SbomPackage
from .deps import Principal, admin, analyst, check_csrf, client_ip, principal, reader

router = APIRouter(prefix="/api/v1")


def _app_or_404(db: Session, slug: str) -> App:
    app = db.scalars(select(App).where(App.slug == slug)).first()
    if app is None:
        raise HTTPException(404, f"No app called {slug!r}.")
    return app


@router.get("/health", tags=["meta"])
def health(db: Session = Depends(get_db)) -> dict:
    db.execute(text("select 1"))
    return {"status": "ok"}


# ------------------------------------------------------------------ apps


class AppIn(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9\-]{0,99}$")
    name: str
    source: AppSource
    owner_team: str | None = None
    owner_email: str | None = None
    criticality: int = Field(3, ge=1, le=4)
    internet_facing: bool = False
    expected_refresh_days: int | None = Field(None, ge=1, le=3650)


@router.get("/apps", tags=["apps"])
def list_apps(p: Principal = Depends(reader), db: Session = Depends(get_db)) -> list[dict]:
    out = []
    for s in queries.app_summaries(db):
        d = queries.app_to_dict(s["app"])
        d.update(open_findings=s["open"], kev_findings=s["kev"],
                 worst_priority=f"P{s['worst']}" if s["worst"] else None)
        out.append(d)
    return out


@router.post("/apps", status_code=201, tags=["apps"])
def create_app(body: AppIn, request: Request, p: Principal = Depends(admin),
               db: Session = Depends(get_db)) -> dict:
    check_csrf(request, p)
    if db.scalars(select(App).where(App.slug == body.slug)).first():
        raise HTTPException(409, f"An app called {body.slug!r} already exists.")
    refresh = body.expected_refresh_days or (180 if body.source == AppSource.vendor else 7)
    app = App(**body.model_dump(exclude={"expected_refresh_days"}), expected_refresh_days=refresh)
    db.add(app)
    audit.record(db, p.actor, "app.created", f"app:{body.slug}", client_ip(request))
    db.commit()
    return queries.app_to_dict(app)


@router.get("/apps/{slug}", tags=["apps"])
def get_app(slug: str, p: Principal = Depends(reader), db: Session = Depends(get_db)) -> dict:
    return queries.app_to_dict(_app_or_404(db, slug))


# ------------------------------------------------------------------ SBOMs


async def _read_upload(request: Request) -> bytes:
    """Read the SBOM from a raw JSON body or a multipart 'file' field, enforcing the cap
    while streaming so an oversized upload never sits whole in memory."""
    limit = get_settings().max_sbom_mb * 1024 * 1024
    ctype = request.headers.get("content-type", "")
    if ctype.startswith("multipart/form-data"):
        form = await request.form(max_part_size=limit + 1)
        up = form.get("file")
        if up is None or isinstance(up, str):
            raise HTTPException(422, "Send the SBOM in a form field named 'file'.")
        data = await up.read(limit + 1)
    else:
        buf = bytearray()
        async for chunk in request.stream():
            buf.extend(chunk)
            if len(buf) > limit:
                break
        data = bytes(buf)
    if len(data) > limit:
        raise HTTPException(413, f"The file is larger than the {get_settings().max_sbom_mb} MB limit.")
    return data


@router.post("/apps/{slug}/sboms", status_code=201, tags=["sboms"])
async def upload_sbom(slug: str, request: Request, p: Principal = Depends(principal),
                      db: Session = Depends(get_db)) -> JSONResponse:
    check_csrf(request, p)
    app = _app_or_404(db, slug)
    if not p.can_ingest(app):
        raise HTTPException(403, f"You can't upload SBOMs for {slug!r}.")
    data = await _read_upload(request)
    try:
        result = ingest(db, app, data, uploaded_by=p.actor, source_ip=client_ip(request))
    except IngestError as e:
        raise HTTPException(e.status_code, str(e)) from e
    return JSONResponse(result.as_dict(), status_code=200 if result.duplicate else 201)


@router.get("/apps/{slug}/sboms", tags=["sboms"])
def list_sboms(slug: str, p: Principal = Depends(reader), db: Session = Depends(get_db)) -> list[dict]:
    app = _app_or_404(db, slug)
    docs = db.scalars(
        select(SbomDocument).where(SbomDocument.app_id == app.id).order_by(SbomDocument.received_at.desc())
    )
    return [
        {
            "id": d.id,
            "is_current": d.is_current,
            "received_at": d.received_at.isoformat(),
            "last_confirmed_at": d.last_confirmed_at.isoformat(),
            "spdx_version": d.spdx_version,
            "namespace": d.spdx_namespace,
            "creators": d.creators,
            "sha256": d.sha256,
            "packages": d.package_count,
            "unresolved": d.unresolved_count,
            "supersedes": d.supersedes_id,
            "uploaded_by": d.uploaded_by,
            "diff": {k: d.diff.get(k) for k in ("first_version", "added", "removed", "changed")},
        }
        for d in docs
    ]


def _sbom(db: Session, app: App, sbom_id: int) -> SbomDocument:
    d = db.get(SbomDocument, sbom_id)
    if d is None or d.app_id != app.id:
        raise HTTPException(404, "No such SBOM for this app.")
    return d


@router.get("/apps/{slug}/sboms/{sbom_id}/raw", tags=["sboms"])
def download_sbom(slug: str, sbom_id: int, request: Request, p: Principal = Depends(reader),
                  db: Session = Depends(get_db)) -> Response:
    app = _app_or_404(db, slug)
    d = _sbom(db, app, sbom_id)
    audit.record(db, p.actor, "sbom.downloaded", f"sbom:{d.id}", client_ip(request))
    db.commit()
    return Response(
        d.raw_bytes,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{app.slug}-sbom-{d.id}.spdx.json"'},
    )


@router.get("/apps/{slug}/sboms/{sbom_id}/packages", tags=["sboms"])
def sbom_packages(slug: str, sbom_id: int, p: Principal = Depends(reader),
                  db: Session = Depends(get_db)) -> list[dict]:
    app = _app_or_404(db, slug)
    d = _sbom(db, app, sbom_id)
    rows = db.execute(
        select(SbomPackage, Package).join(Package).where(SbomPackage.sbom_id == d.id).order_by(Package.purl)
    ).all()
    return [
        {"purl": pk.purl, "ecosystem": pk.ecosystem, "name": pk.name, "version": pk.version,
         "unresolved": pk.unresolved, "direct": sp.direct, "license": sp.license_declared}
        for sp, pk in rows
    ]


@router.get("/apps/{slug}/sboms/{sbom_id}/diff", tags=["sboms"])
def sbom_diff(slug: str, sbom_id: int, p: Principal = Depends(reader), db: Session = Depends(get_db)) -> dict:
    app = _app_or_404(db, slug)
    return _sbom(db, app, sbom_id).diff


# ------------------------------------------------------------------ findings


def _priority_arg(v: str | None) -> int | None:
    if not v:
        return None
    m = re.fullmatch(r"[Pp]?([1-4])", v.strip())
    if not m:
        raise HTTPException(422, "min_priority is P1, P2, P3 or P4.")
    return int(m.group(1))


def _csv(rows: list[dict], filename: str) -> StreamingResponse:
    buf = io.StringIO()
    if rows:
        w = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
        w.writeheader()
        for r in rows:
            w.writerow({k: (";".join(v) if isinstance(v, list) else v) for k, v in r.items()})
    buf.seek(0)
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/findings", tags=["findings"])
def list_findings(
    app: str | None = None,
    owner: str | None = None,
    kev: bool | None = None,
    min_priority: str | None = None,
    status: str = Query("open", pattern="^(open|risk_accepted|false_positive|closed|all)$"),
    type: str | None = Query(None, pattern="^(vulnerable|outdated)$"),
    q: str | None = None,
    limit: int = Query(200, ge=1, le=5000),
    offset: int = Query(0, ge=0),
    format: str = Query("json", pattern="^(json|csv)$"),
    p: Principal = Depends(reader),
    db: Session = Depends(get_db),
):
    f = queries.FindingFilter(app=app, owner=owner, kev=kev, min_priority=_priority_arg(min_priority),
                              status=status, type=type, q=q, limit=limit, offset=offset)
    rows, total = queries.list_findings(db, f)
    base = get_settings().base_url
    items = [queries.finding_to_dict(x, base) for x in rows]
    if format == "csv":
        return _csv(items, "flambe-findings.csv")
    return {"total": total, "limit": limit, "offset": offset, "items": items}


def _finding(db: Session, fid: int) -> Finding:
    f = db.get(Finding, fid)
    if f is None:
        raise HTTPException(404, "No such finding.")
    return f


@router.get("/findings/{fid}", tags=["findings"])
def get_finding(fid: int, p: Principal = Depends(reader), db: Session = Depends(get_db)) -> dict:
    f = _finding(db, fid)
    d = queries.finding_to_dict(f, get_settings().base_url)
    d["events"] = [
        {"at": e.at.isoformat(), "actor": e.actor, "old_status": e.old_status,
         "new_status": e.new_status, "reason": e.reason}
        for e in f.events
    ]
    return d


class StatusIn(BaseModel):
    status: FindingStatus
    reason: str = ""
    accepted_until: date | None = None


@router.post("/findings/{fid}/status", tags=["findings"])
def set_finding_status(fid: int, body: StatusIn, request: Request, p: Principal = Depends(analyst),
                       db: Session = Depends(get_db)) -> dict:
    check_csrf(request, p)
    f = _finding(db, fid)
    try:
        triage.set_status(db, f, body.status, p.actor, body.reason, body.accepted_until, client_ip(request))
    except triage.TriageError as e:
        raise HTTPException(422, str(e)) from e
    return queries.finding_to_dict(f, get_settings().base_url)


class NoteIn(BaseModel):
    note: str = Field(min_length=1, max_length=2000)


@router.post("/findings/{fid}/notes", status_code=201, tags=["findings"])
def add_note(fid: int, body: NoteIn, request: Request, p: Principal = Depends(analyst),
             db: Session = Depends(get_db)) -> dict:
    check_csrf(request, p)
    f = _finding(db, fid)
    triage.add_note(db, f, p.actor, body.note, client_ip(request))
    return {"ok": True}


# ------------------------------------------------------------------ search


@router.get("/search", tags=["search"])
def search(q: str = Query(..., min_length=2, max_length=300), format: str = Query("json", pattern="^(json|csv)$"),
           p: Principal = Depends(reader), db: Session = Depends(get_db)):
    r = queries.search(db, q)
    d = queries.search_to_dict(r)
    if format == "csv":
        rows = []
        for h in d["hits"]:
            vulns = [f"{x['vulnerability']}({x['priority']}{',KEV' if x['kev'] else ''})" for x in h["findings"]]
            rows.append({"app": h["app"], "purl": h["purl"], "version": h["version"], "findings": vulns})
        return _csv(rows, "flambe-who-has.csv")
    return d
