"""login guard events

Revision ID: e7b1c4d9a352
Revises: d4a8e2c6f190
Create Date: 2026-12-07 15:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import webguild.cloud.db

revision: str = 'e7b1c4d9a352'
down_revision: str | None = 'd4a8e2c6f190'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        'login_events',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('org_id', sa.String(length=32), nullable=False),
        sa.Column('at', webguild.cloud.db.UTCDateTime(), nullable=False),
        sa.Column('user_hash', sa.String(length=32), nullable=False),
        sa.Column('ip_hash', sa.String(length=32), nullable=False),
        sa.Column('ok', sa.Boolean(), nullable=False),
        sa.Column('action', sa.String(length=10), nullable=False),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.id'],
                                name=op.f('fk_login_events_org_id_organizations'),
                                ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_login_events')),
    )
    op.create_index('ix_login_events_user', 'login_events', ['org_id', 'user_hash', 'at'])
    op.create_index('ix_login_events_ip', 'login_events', ['org_id', 'ip_hash', 'at'])
    op.create_index('ix_login_events_at', 'login_events', ['at'])


def downgrade() -> None:
    op.drop_index('ix_login_events_at', table_name='login_events')
    op.drop_index('ix_login_events_ip', table_name='login_events')
    op.drop_index('ix_login_events_user', table_name='login_events')
    op.drop_table('login_events')
