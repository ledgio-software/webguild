"""site dns watch (nameserver and mail server changes)

Revision ID: c71b5e0f3a96
Revises: a4e9c3b1d702
Create Date: 2026-12-06 18:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = 'c71b5e0f3a96'
down_revision: str | None = 'a4e9c3b1d702'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('sites') as batch:
        batch.add_column(sa.Column('dns_baseline', sa.JSON(), nullable=True))
        batch.add_column(sa.Column('dns_current', sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('sites') as batch:
        batch.drop_column('dns_current')
        batch.drop_column('dns_baseline')
