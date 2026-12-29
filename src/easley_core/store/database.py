"""Own SQLite connection limits, initialization and ORM transactions."""

import sqlite3
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from importlib.resources import files
from pathlib import Path

from sqlalchemy import Connection, create_engine, delete
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from sqlalchemy.pool import QueuePool

from .models import Base
from .readonly import (
    APPLICATION_ID,
    SCHEMA_HEADER_SQL,
    SCHEMA_VERSION,
    InvalidStore,
    open_readonly,
)


def _connect(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(
        f"{path.as_uri()}?mode=rw",
        uri=True,
        timeout=5,
        check_same_thread=False,
        autocommit=sqlite3.LEGACY_TRANSACTION_CONTROL,
        isolation_level=None,
    )
    try:
        connection.execute("PRAGMA foreign_keys = ON")
    except BaseException:
        connection.close()
        raise
    return connection


def _schema_statements(name: str) -> Iterator[str]:
    script = files(__package__).joinpath(name).read_text(encoding="utf-8")
    pending = ""
    for line in script.splitlines(keepends=True):
        pending += line
        if sqlite3.complete_statement(pending):
            yield pending
            pending = ""
    if pending.strip():
        raise InvalidStore("Incomplete bundled core schema")


def _initialize(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        path.touch(mode=0o600, exist_ok=False)
    except FileExistsError:
        pass
    with closing(_connect(path)) as connection:
        try:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute(SCHEMA_HEADER_SQL).fetchone() == (0, 0):
                if connection.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone():
                    raise InvalidStore("An unversioned core database is not empty")
                for name in (
                    "schema.sql", "invoices.sql", "domain_setup.sql",
                    "workspace_policy.sql", "member_removal.sql", "api_handoff.sql",
                ):
                    for statement in _schema_statements(name):
                        connection.execute(statement)
                connection.execute(f"PRAGMA application_id = {APPLICATION_ID}")
                connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            connection.commit()
        except BaseException:
            connection.rollback()
            raise


def _begin_immediate(connection: Connection) -> None:
    for attempt in range(3):
        try:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            return
        except OperationalError as exc:
            busy = getattr(exc.orig, "sqlite_errorcode", 0) & 0xFF == sqlite3.SQLITE_BUSY
            if not busy or attempt == 2:
                raise
            time.sleep(0.1)


class Database:
    """Share a bounded connection pool without sharing ORM sessions."""

    def __init__(self, path: Path, *, initialize: bool = False) -> None:
        path = path.resolve()
        if initialize:
            try:
                fresh = path.stat().st_size == 0
            except FileNotFoundError:
                fresh = True
            if fresh:
                _initialize(path)
        with open_readonly(path):
            pass
        with closing(_connect(path)) as connection:
            mode = connection.execute("PRAGMA journal_mode = WAL").fetchone()[0]
            if mode != "wal":
                raise InvalidStore("Could not enable WAL on the validated database")

        self._engine = create_engine(
            "sqlite://",
            creator=lambda: _connect(path),
            poolclass=QueuePool,
            pool_size=8,
            max_overflow=0,
            hide_parameters=True,
        )

    @contextmanager
    def read(self) -> Iterator[Session]:
        """Read from one snapshot without permitting writes on its connection."""
        with self._engine.connect() as connection:
            connection.exec_driver_sql("PRAGMA query_only = ON")
            try:
                connection.exec_driver_sql("BEGIN")
                with Session(bind=connection, autoflush=False) as session:
                    yield session
            finally:
                connection.rollback()
                connection.exec_driver_sql("PRAGMA query_only = OFF")

    @contextmanager
    def write(self) -> Iterator[Session]:
        """Take the writer lock before exposing a session and commit once."""
        with self._engine.begin() as connection:
            _begin_immediate(connection)
            with Session(bind=connection, expire_on_commit=False) as session:
                yield session
                session.flush()

    def close(self) -> None:
        """Release idle connections."""
        self._engine.dispose()

    def reset(self) -> None:
        """Clear application rows while preserving the schema and sequences."""
        with self.write() as session:
            for table in reversed(Base.metadata.sorted_tables):
                session.execute(delete(table))
