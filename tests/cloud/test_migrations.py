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
from webguild.cloud.migrate import (
    LOCK_TABLE,
    _with_connection,
    alembic_config,
    include_object,
    status,
)


def _diff(conn: Any) -> list[Any]:
    ctx = MigrationContext.configure(conn, opts={"compare_type": True,
                                                  "include_object": include_object})
    return compare_metadata(ctx, Base.metadata)


def _downgrade_all(conn: Any) -> None:
    cfg = alembic_config()
    cfg.attributes["connection"] = conn
    command.downgrade(cfg, "base")


def _tables(conn: Any) -> set[str]:
    return set(inspect(conn).get_table_names()) - {"alembic_version", LOCK_TABLE}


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


async def test_two_processes_can_migrate_at_once(tmp_path: Path) -> None:
    """The web app and the worker may start together: one migrates, the other waits."""
    import asyncio

    url = f"sqlite+aiosqlite:///{(tmp_path / 'race.db').as_posix()}"
    first, second = Database(url), Database(url)
    try:
        await asyncio.gather(first.migrate(), second.migrate())
        current, head = await status(first)
        assert current == head
    finally:
        await first.dispose()
        await second.dispose()


async def test_migrations_on_postgres() -> None:
    """With WEBGUILD_TEST_POSTGRES set (CI): the migrations build the models' schema there too."""
    import os

    import pytest
    from sqlalchemy import text

    url = os.environ.get("WEBGUILD_TEST_POSTGRES")
    if not url:
        pytest.skip("set WEBGUILD_TEST_POSTGRES to a throwaway PostgreSQL database")
    first, second = Database(url), Database(url)
    try:
        async with first.engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
        import asyncio

        await asyncio.gather(first.migrate(), second.migrate())  # the advisory lock
        assert await _with_connection(first, _diff) == []
        await _with_connection(first, _downgrade_all)
        await first.migrate()
        assert await _with_connection(first, _diff) == []
    finally:
        await first.dispose()
        await second.dispose()
