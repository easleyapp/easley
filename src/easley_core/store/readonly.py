"""Read an existing core installation without changing its database."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import Connection, create_engine, inspect
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from .invariants import InvariantError, validate_rows
from .models import Base

APPLICATION_ID = 0x4541534C  # EASL
SCHEMA_VERSION = 1
SCHEMA_HEADER_SQL = (
    "SELECT application_id, user_version FROM pragma_application_id(), pragma_user_version()"
)


class InvalidStore(ValueError):
    """The database cannot be used as an existing core installation."""


def require_release_schema(connection: Connection) -> None:
    """Require the application identifier and schema version of an Easley store."""
    application_id, version = connection.exec_driver_sql(SCHEMA_HEADER_SQL).one()
    if application_id != APPLICATION_ID:
        raise InvalidStore("SQLite application ID does not identify an Easley core database")
    if version != SCHEMA_VERSION:
        raise InvalidStore(f"Unsupported core schema version {version}")


def _connect(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(
        f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=5
    )
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA query_only = ON")
    except BaseException:
        connection.close()
        raise
    return connection


def _validate(session: Session) -> None:
    connection = session.connection()
    connection.exec_driver_sql("BEGIN")
    require_release_schema(connection)
    tables = Base.metadata.tables
    schema = inspect(connection)
    if set(schema.get_table_names()) != set(tables):
        raise InvalidStore("Core database has an unexpected table inventory")
    for table in tables.values():
        columns = {
            column["name"]: column for column in schema.get_columns(table.name)
        }
        if set(columns) != set(table.columns.keys()):
            raise InvalidStore(f"Core database has unexpected columns in {table.name}")
        for column in table.columns:
            stored = columns[column.name]
            if str(stored["type"]) != str(column.type):
                raise InvalidStore(
                    f"Core database has an unexpected type in {table.name}.{column.name}"
                )
        if schema.get_pk_constraint(table.name)["constrained_columns"] != list(
            table.primary_key.columns.keys()
        ):
            raise InvalidStore(f"Core database has an unexpected key in {table.name}")

    if not any(
        index["name"] == "idx_workspaces_personal_owner"
        and index["unique"] and index["column_names"] == ["owner_email"]
        for index in schema.get_indexes("workspaces")
    ):
        raise InvalidStore("Core database is missing the workspace owner index")

    if (
        connection.exec_driver_sql("PRAGMA quick_check(1)").scalar_one() != "ok"
        or connection.exec_driver_sql("PRAGMA foreign_key_check").first() is not None
    ):
        raise InvalidStore("Core database failed SQLite integrity checks")
    try:
        validate_rows(session)
    except InvariantError as exc:
        raise InvalidStore(str(exc)) from exc


@contextmanager
def open_readonly(path: Path) -> Iterator[Session]:
    """Verify the version and structure before yielding a read-only ORM session."""
    if not path.is_file():
        raise InvalidStore("Core database file does not exist")
    engine = create_engine(
        "sqlite://",
        creator=lambda: _connect(path),
        poolclass=NullPool,
        hide_parameters=True,
    )
    try:
        with Session(engine, autoflush=False) as session:
            try:
                _validate(session)
            except (SQLAlchemyError, sqlite3.Error) as exc:
                raise InvalidStore("Could not inspect the core database") from exc
            yield session
    finally:
        engine.dispose()
