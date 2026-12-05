"""Migrations must build exactly the schema that models.py describes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import inspect

from webguild.cloud import models  # noqa: F401
from webguild.cloud.db import Base, Database
from webguild.cloud.migrate import _with_connection, alembic_config, status


def _diff(conn: Any) -> list[Any]:
    ctx = MigrationContext.configure(conn, opts={"compare_type": True})
    return compare_metadata(ctx, Base.metadata)


def _downgrade_all(conn: Any) -> None:
    cfg = alembic_config()
    cfg.attributes["connection"] = conn
    command.downgrade(cfg, "base")


def _tables(conn: Any) -> set[str]:
    return set(inspect(conn).get_table_names()) - {"alembic_version"}


async def test_migrations_match_models(tmp_path: Path) -> None:
    db = Database(f"sqlite+aiosqlite:///{(tmp_path / 'm.db').as_posix()}")
    try:
        await db.migrate()
        current, head = await status(db)
        assert current == head
        diff = await _with_connection(db, _diff)
        assert diff == [], (
            "models.py and the migrations differ. Run: webguild-cloud make-migration '...'"
        )

        # Downgrade works too, and upgrading again gives the same result.
        await _with_connection(db, _downgrade_all)
        assert await _with_connection(db, _tables) == set()
        await db.migrate()
        assert await _with_connection(db, _diff) == []
    finally:
        await db.dispose()
