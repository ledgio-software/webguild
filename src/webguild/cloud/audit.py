"""Audit log of staff actions. Customers trust us with their weak spots, so every time staff
look at or change a customer's account, it is recorded."""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.models import AuditLog


def record(
    db: AsyncSession, actor_email: str, action: str, *, org_id: str | None = None,
    **detail: Any,
) -> None:
    """Add an entry; it is saved with the caller's next commit."""
    db.add(AuditLog(actor_email=actor_email, action=action, org_id=org_id, detail=detail))
