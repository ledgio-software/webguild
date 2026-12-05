"""Alembic environment. The connection is passed in by webguild.cloud.migrate."""

from __future__ import annotations

from alembic import context

from webguild.cloud import models  # noqa: F401  (registers the tables)
from webguild.cloud.db import Base
from webguild.cloud.migrate import include_object

target_metadata = Base.metadata


def run(connection) -> None:  # type: ignore[no-untyped-def]
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        include_object=include_object,
        render_as_batch=connection.dialect.name == "sqlite",  # SQLite can't ALTER much
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


connection = context.config.attributes.get("connection")
if connection is None:
    raise RuntimeError("Run migrations with `webguild-cloud migrate`, not the alembic command.")
run(connection)
