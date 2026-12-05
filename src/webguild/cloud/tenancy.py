"""Customer data separation.

All reads of customer-owned rows go through these helpers, which always filter by the
caller's organisation. A row that belongs to another organisation is reported as
"not found", never "forbidden", so its existence is not revealed.
"""

from __future__ import annotations

from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.models import (
    Agent,
    Alert,
    Channel,
    Delivery,
    FindingDecision,
    FindingRow,
    Heartbeat,
    HeartbeatPing,
    Invite,
    Scan,
    Site,
    User,
)


class NotFound(Exception):
    pass


def owned[T: (Site, Scan, FindingRow, Alert, Invite, User, FindingDecision, Heartbeat,
              HeartbeatPing, Agent, Channel, Delivery)](
    model: type[T], org_id: str
) -> Select[tuple[T]]:
    """SELECT model WHERE org_id = :org_id — the starting point for every customer query."""
    return select(model).where(model.org_id == org_id)


async def get_owned[T: (Site, Scan, FindingRow, Alert, Invite, User, FindingDecision, Heartbeat,
                        HeartbeatPing, Agent, Channel, Delivery)](
    db: AsyncSession, model: type[T], org_id: str, row_id: str
) -> T:
    row = (await db.execute(owned(model, org_id).where(model.id == row_id))).scalar_one_or_none()
    if row is None:
        raise NotFound(f"{model.__name__} not found")
    return row
