"""Transactions for synchronous feature repositories and the platform guard.

Each request checks out its own connection. PostgreSQL transaction locks also
serialize read/modify/write sequences between workers of the same tenant.
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any


class Transaction:
    """Execute trusted repository templates. Values are always driver-bound."""

    def __init__(self, connection: Any, postgres: bool):
        self.connection = connection
        self.postgres = postgres

    def execute(self, sql: str, parameters: Sequence[Any] = ()) -> Any:
        if not parameters:
            return self.connection.execute(sql)
        # The portable SQL subset reserves '?' exclusively for bound values.
        if sql.count("?") != len(parameters):
            raise ValueError("SQL bind count mismatch")
        if self.postgres:
            sql = sql.replace("%", "%%").replace("?", "%s")
        return self.connection.execute(sql, tuple(parameters))

    def executescript(self, ddl: str) -> None:
        """Run simple table/index DDL without SQLite executescript's auto-commit."""
        statement = ""
        for char in ddl:
            statement += char
            if char == ";" and sqlite3.complete_statement(statement):
                self.execute(statement)
                statement = ""
        if statement.strip():
            self.execute(statement)


class RepositoryDatabase:
    """Shared, lifecycle-owned pool for Postgres or a durable SQLite file."""

    def __init__(self, path: Path | str, *, url: str | None = None):
        self.pool = None
        self.path: Path | None = None
        self.closed = False
        if url is not None:
            from sqlalchemy import make_url

            target = make_url(url)
            if not target.database:
                raise ValueError("Database name required")
            if target.get_backend_name() in {"postgresql", "postgres"}:
                from psycopg.rows import dict_row
                from psycopg_pool import ConnectionPool

                dsn = target.set(drivername="postgresql").render_as_string(
                    hide_password=False
                )
                self.pool = ConnectionPool(
                    dsn,
                    min_size=0,
                    max_size=8,
                    max_waiting=64,
                    timeout=10,
                    kwargs={"row_factory": dict_row, "connect_timeout": 5},
                    open=True,
                )
                return
            if target.get_backend_name() != "sqlite":
                raise ValueError("Unsupported DATABASE_URL")
            path = target.database
        if str(path) in {"", ":memory:"}:
            raise ValueError("Platform state requires a durable database")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path, timeout=30)) as connection:
            connection.execute("PRAGMA journal_mode=WAL")

    @classmethod
    def configured(cls, path: Path | str) -> RepositoryDatabase:
        return cls(path, url=os.environ.get("DATABASE_URL"))

    @contextmanager
    def transaction(self, scope: str | None = None) -> Iterator[Transaction]:
        """Use an explicit scope for mutations, including schema migration."""
        if self.closed:
            raise RuntimeError("Database closed")
        if self.pool is not None:
            with self.pool.connection() as conn, conn.transaction():
                if scope is not None:
                    conn.execute("SET LOCAL lock_timeout = '10s'")
                    # CREATE INDEX IF NOT EXISTS still takes table locks.
                    # Acquire the schema barrier before touching any table.
                    # Ordinary writers share the barrier across all tenants.
                    if scope == "platform:schema":
                        conn.execute("SELECT pg_advisory_xact_lock(382002)")
                    else:
                        conn.execute("SELECT pg_advisory_xact_lock_shared(382002)")
                    conn.execute(
                        "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                        (scope,),
                    )
                else:
                    conn.execute(
                        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
                    )
                yield Transaction(conn, True)
            return
        assert self.path is not None
        with closing(sqlite3.connect(self.path, timeout=30)) as conn, conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            if scope is None:
                conn.execute("PRAGMA query_only=ON")
            conn.execute("BEGIN IMMEDIATE" if scope is not None else "BEGIN")
            yield Transaction(conn, False)

    def close(self) -> None:
        self.closed = True
        if self.pool is not None:
            self.pool.close()


def database_for(source: RepositoryDatabase | Path | str | None) -> RepositoryDatabase:
    """Explicit files isolate embedded hosts. Server routes pass the shared pool."""
    if isinstance(source, RepositoryDatabase):
        return source
    if source is not None:
        return RepositoryDatabase(source)
    from openjarvis.core.platform_auth import resolve_platform_db_path

    return RepositoryDatabase.configured(resolve_platform_db_path())
