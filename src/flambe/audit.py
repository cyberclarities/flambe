"""Audit trail: every write, every sign-in, and every API call by a service token."""

from __future__ import annotations

from sqlalchemy.orm import Session

from .models import AuditLog


def record(
    session: Session,
    actor: str,
    action: str,
    target: str | None = None,
    source_ip: str | None = None,
    **detail,
) -> None:
    session.add(AuditLog(actor=actor, action=action, target=target, source_ip=source_ip, detail=detail))
