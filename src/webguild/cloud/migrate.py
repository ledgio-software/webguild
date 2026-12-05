"""Database migrations (Alembic), run from Python rather than an alembic.ini.

    webguild-cloud migrate                     # bring the database up to date
    webguild-cloud make-migration "add x"      # after changing models.py (development)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import text

from webguild.cloud.db import Database

MIGRATIONS_DIR = Path(__file__).parent / "migrations"


def alembic_config() -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    return cfg


async def _with_connection(db: Database, fn: Any, *args: Any) -> Any:
    async with db.engine.begin() as conn:
        return await conn.run_sync(fn, *args)


MIGRATION_LOCK = 0x5745_4247  # "WEBG": any fixed number, the same in every process
LOCK_TABLE = "webguild_migration_lock"  # SQLite only; not a model


def include_object(obj: Any, name: str | None, type_: str, reflected: bool,
                   compare_to: Any) -> bool:
    """For Alembic: ignore the lock table when comparing with models.py."""
    return not (type_ == "table" and name == LOCK_TABLE)


def _lock(sync_conn: Any) -> None:
    """Only one process migrates at a time: the web app and the worker may start together.
    The other waits here, then finds nothing left to do. Released when the transaction ends."""
    if sync_conn.dialect.name == "postgresql":
        sync_conn.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": MIGRATION_LOCK})
    elif sync_conn.dialect.name == "sqlite":
        # A write takes SQLite's database lock for the rest of the transaction.
        sync_conn.execute(text(f"CREATE TABLE IF NOT EXISTS {LOCK_TABLE} (id INTEGER)"))
        sync_conn.execute(text(f"DELETE FROM {LOCK_TABLE}"))  # noqa: S608  (a constant)


def _upgrade(sync_conn: Any, revision: str) -> None:
    _lock(sync_conn)
    cfg = alembic_config()
    cfg.attributes["connection"] = sync_conn
    command.upgrade(cfg, revision)


def _autogenerate(sync_conn: Any, message: str) -> None:
    cfg = alembic_config()
    cfg.attributes["connection"] = sync_conn
    command.revision(cfg, message=message, autogenerate=True)


def _current(sync_conn: Any) -> str | None:
    return MigrationContext.configure(sync_conn).get_current_revision()


async def upgrade(db: Database, revision: str = "head") -> None:
    await _with_connection(db, _upgrade, revision)


async def make_migration(db: Database, message: str) -> None:
    """Write a new migration from the difference between models.py and the database."""
    await _with_connection(db, _autogenerate, message)


async def status(db: Database) -> tuple[str | None, str | None]:
    """(revision the database is at, newest revision in the code)."""
    head = ScriptDirectory.from_config(alembic_config()).get_current_head()
    return await _with_connection(db, _current), head
