"""Analyst actions on a finding. Every action leaves a finding_event and an audit entry."""

from __future__ import annotations

from datetime import date, datetime, timezone

from sqlalchemy.orm import Session

from . import audit
from .models import Finding, FindingEvent, FindingStatus


class TriageError(ValueError):
    pass


ALLOWED = {
    FindingStatus.risk_accepted: "Accept risk",
    FindingStatus.false_positive: "False positive",
    FindingStatus.open: "Reopen",
}


def set_status(
    db: Session,
    f: Finding,
    new: FindingStatus,
    actor: str,
    reason: str,
    accepted_until: date | None = None,
    source_ip: str | None = None,
) -> None:
    reason = (reason or "").strip()
    if new not in ALLOWED:
        raise TriageError("Closed is set by Flambe when a new SBOM or advisory shows the fix.")
    if f.status == FindingStatus.closed:
        raise TriageError("This finding is closed by the data; it reopens on its own if the package comes back.")
    if new != FindingStatus.open and not reason:
        raise TriageError("Give a reason; it goes in the finding's history.")
    if new == FindingStatus.risk_accepted:
        if accepted_until is None:
            raise TriageError("Accepted risk needs an expiry date.")
        if accepted_until <= date.today():
            raise TriageError("The expiry date must be in the future.")
    old = f.status
    f.status = new
    f.accepted_until = accepted_until if new == FindingStatus.risk_accepted else None
    f.last_changed = datetime.now(timezone.utc)
    note = reason or ALLOWED[new]
    if accepted_until and new == FindingStatus.risk_accepted:
        note = f"{note} (until {accepted_until.isoformat()})"
    db.add(FindingEvent(finding=f, old_status=old.value, new_status=new.value, actor=actor, reason=note))
    audit.record(db, actor, "finding.status", f"finding:{f.id}", source_ip,
                 old=old.value, new=new.value, reason=reason,
                 accepted_until=accepted_until.isoformat() if accepted_until else None)
    db.commit()


def add_note(db: Session, f: Finding, actor: str, note: str, source_ip: str | None = None) -> None:
    note = (note or "").strip()
    if not note:
        raise TriageError("The note is empty.")
    db.add(FindingEvent(finding=f, old_status=f.status.value, new_status=f.status.value, actor=actor,
                        reason=f"Note: {note[:2000]}"))
    audit.record(db, actor, "finding.note", f"finding:{f.id}", source_ip)
    db.commit()
