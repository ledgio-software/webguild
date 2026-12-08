"""security events (attacker-visibility telemetry)

Revision ID: a1d7e4f90c22
Revises: f3c0a7d12b84
Create Date: 2026-12-08 13:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import webguild.cloud.db

revision: str = 'a1d7e4f90c22'
down_revision: str | None = 'f3c0a7d12b84'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        'security_events',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('at', webguild.cloud.db.UTCDateTime(), nullable=False),
        sa.Column('kind', sa.String(length=30), nullable=False),
        sa.Column('source', sa.String(length=32), nullable=False),
        sa.Column('org_id', sa.String(length=32), nullable=True),
        sa.Column('detail', sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_security_events')),
    )
    op.create_index('ix_security_events_at', 'security_events', ['at'])
    op.create_index('ix_security_events_source', 'security_events', ['source', 'at'])


def downgrade() -> None:
    op.drop_index('ix_security_events_source', table_name='security_events')
    op.drop_index('ix_security_events_at', table_name='security_events')
    op.drop_table('security_events')
