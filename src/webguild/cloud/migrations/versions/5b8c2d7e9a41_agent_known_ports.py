"""agent known ports (network guard)

Revision ID: 5b8c2d7e9a41
Revises: e250df2f52cc
Create Date: 2026-12-05 18:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '5b8c2d7e9a41'
down_revision: str | None = 'e250df2f52cc'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('agents') as batch:
        batch.add_column(sa.Column('known_ports', sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('agents') as batch:
        batch.drop_column('known_ports')
