"""site uptime keyword (silent-breakage check)

Revision ID: f3c0a7d12b84
Revises: e7b1c4d9a352
Create Date: 2026-12-08 12:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = 'f3c0a7d12b84'
down_revision: str | None = 'e7b1c4d9a352'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('sites') as batch:
        batch.add_column(sa.Column('uptime_keyword', sa.String(length=200), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('sites') as batch:
        batch.drop_column('uptime_keyword')
