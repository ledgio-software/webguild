"""software vulnerabilities (agent inventory, OSV cache)

Revision ID: 8d3f1a6c2b57
Revises: 5b8c2d7e9a41
Create Date: 2026-12-06 10:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import webguild.cloud.db

revision: str = '8d3f1a6c2b57'
down_revision: str | None = '5b8c2d7e9a41'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        'vuln_records',
        sa.Column('id', sa.String(length=120), nullable=False),
        sa.Column('data', sa.JSON(), nullable=False),
        sa.Column('fetched_at', webguild.cloud.db.UTCDateTime(), nullable=False),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_vuln_records')),
    )
    with op.batch_alter_table('agents') as batch:
        batch.add_column(sa.Column('inventory', sa.JSON(), nullable=True))
        batch.add_column(sa.Column('inventory_at', webguild.cloud.db.UTCDateTime(), nullable=True))
        batch.add_column(sa.Column('vulns', sa.JSON(), nullable=True))
        batch.add_column(sa.Column('vulns_checked_at', webguild.cloud.db.UTCDateTime(),
                                   nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('agents') as batch:
        batch.drop_column('vulns_checked_at')
        batch.drop_column('vulns')
        batch.drop_column('inventory_at')
        batch.drop_column('inventory')
    op.drop_table('vuln_records')
