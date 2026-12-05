"""security events (admins baseline, website folder watch)

Revision ID: a4e9c3b1d702
Revises: 8d3f1a6c2b57
Create Date: 2026-12-06 14:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = 'a4e9c3b1d702'
down_revision: str | None = '8d3f1a6c2b57'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('agents') as batch:
        batch.add_column(sa.Column('known_admins', sa.JSON(), nullable=True))
        batch.add_column(sa.Column('watch_folder', sa.String(length=500), nullable=True))
        batch.add_column(sa.Column('files_baseline', sa.Integer(), server_default='0',
                                   nullable=False))


def downgrade() -> None:
    with op.batch_alter_table('agents') as batch:
        batch.drop_column('files_baseline')
        batch.drop_column('watch_folder')
        batch.drop_column('known_admins')
