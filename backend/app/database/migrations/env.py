"""Runs migrations: on the gateway's own connection at startup, or from the `alembic` command."""

from alembic import context

from backend.app.database.engine import URL_ENV, Database, DatabaseConfigError
from backend.app.database.tables import metadata


def run(connection) -> None:
    context.configure(connection=connection, target_metadata=metadata)
    with context.begin_transaction():
        context.run_migrations()


connection = context.config.attributes.get("connection")
if connection is not None:
    run(connection)
else:
    database = Database.from_env()
    if database is None:
        raise DatabaseConfigError(f"Set {URL_ENV} first")
    with database.transaction() as connection:
        run(connection)
