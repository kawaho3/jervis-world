"""Shared transactional storage for the feature routers.

A conflict on the same composite key takes a PostgreSQL row lock or a
SQLite write lock. State and the business mutation commit together.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import URL, make_url, text
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine

from openjarvis.core.batch1._shared import Batch01ConflictError, canonical_json
from openjarvis.core.platform_auth import resolve_platform_db_path

_MIGRATIONS = (
    (
        "platform/001",
        (
            """CREATE TABLE jw_coordination (
            tenant TEXT NOT NULL, feature TEXT NOT NULL, kind TEXT NOT NULL,
            item TEXT NOT NULL, payload TEXT, expires DOUBLE PRECISION NOT NULL,
            PRIMARY KEY (tenant, feature, kind, item))""",
            "CREATE INDEX jw_expiry ON jw_coordination (expires)",
        ),
    ),
)


def _positive(*numbers: float) -> None:
    if any(not math.isfinite(x) or x <= 0 for x in numbers):
        raise ValueError("Expected finite positive values")


class PlatformStore:
    """One async engine per process. Supply tenant IDs from verified principals."""

    def __init__(self, url: str | None = None, *, path: Path | None = None):
        value = os.getenv("DATABASE_URL") if url is None else url
        if value is None:
            db = resolve_platform_db_path(path)
            db.parent.mkdir(parents=True, exist_ok=True)
            target = URL.create("sqlite+aiosqlite", database=str(db))
        else:
            target = make_url(value)
            drivers = {
                "postgres": "postgresql+asyncpg",
                "postgresql": "postgresql+asyncpg",
                "sqlite": "sqlite+aiosqlite",
            }
            if target.get_backend_name() not in drivers or not target.database:
                raise ValueError("DATABASE_URL must specify PostgreSQL or SQLite")
            target = target.set(drivername=drivers[target.get_backend_name()])
        self.postgres = target.get_backend_name() == "postgresql"
        self.engine = create_async_engine(
            target,
            pool_pre_ping=True,
            connect_args={} if self.postgres else {"timeout": 30},
        )

    async def close(self) -> None:
        """Release all idle connections on application shutdown."""
        await self.engine.dispose()

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[AsyncConnection]:
        """Provide a rollback-safe transaction, including SQLite DDL."""
        async with self.engine.connect() as conn:
            if not self.postgres:
                await conn.exec_driver_sql("PRAGMA foreign_keys=ON")
                await conn.exec_driver_sql("BEGIN IMMEDIATE")
            else:
                await conn.begin()
            try:
                yield conn
                await conn.commit()
            except BaseException:
                await conn.rollback()
                raise

    async def migrate(
        self, migrations: Iterable[tuple[str, tuple[str, ...]]] = ()
    ) -> None:
        """Apply ordered, trusted single-statement migrations exactly once."""
        async with self.transaction() as conn:
            if self.postgres:
                await conn.execute(text("SELECT pg_advisory_xact_lock(382001)"))
            await conn.execute(
                text("""CREATE TABLE IF NOT EXISTS jw_migrations (
                revision TEXT PRIMARY KEY, digest TEXT NOT NULL)""")
            )
            for revision, statements in (*_MIGRATIONS, *migrations):
                if (
                    not revision.strip()
                    or not statements
                    or not all(s.strip() for s in statements)
                ):
                    raise ValueError("Empty migration")
                params = {
                    "revision": revision,
                    "digest": hashlib.sha256(
                        canonical_json(statements).encode()
                    ).hexdigest(),
                }
                prior = await conn.scalar(
                    text("SELECT digest FROM jw_migrations WHERE revision=:revision"),
                    params,
                )
                if prior is not None:
                    if prior != params["digest"]:
                        raise ValueError(f"Changed migration {revision}")
                    continue
                for statement in statements:
                    await conn.exec_driver_sql(statement)
                await conn.execute(
                    text("INSERT INTO jw_migrations VALUES (:revision,:digest)"), params
                )

    async def _now(self, conn: AsyncConnection) -> float:
        if self.postgres:
            return float(
                await conn.scalar(text("SELECT EXTRACT(EPOCH FROM clock_timestamp())"))
            )
        return float(
            await conn.scalar(text("SELECT (julianday('now')-2440587.5)*86400"))
        )

    async def prune(self) -> int:
        """Delete expired coordination state without touching active records."""
        async with self.transaction() as conn:
            result = await conn.execute(
                text("DELETE FROM jw_coordination WHERE expires<=:now"),
                {"now": await self._now(conn)},
            )
            return result.rowcount

    @asynccontextmanager
    async def _locked(
        self, tenant: str, feature: str, kind: str, item: str, ttl: float
    ):
        _positive(ttl)
        if any(not v.strip() or len(v.encode()) > 512 for v in (tenant, feature, item)):
            raise ValueError("Missing or oversized coordination key")
        key = dict(tenant=tenant, feature=feature, kind=kind, item=item)
        async with self.transaction() as conn:
            await conn.execute(
                text("""INSERT INTO jw_coordination
                (tenant,feature,kind,item,expires)
                VALUES (:tenant,:feature,:kind,:item,0)
                ON CONFLICT (tenant,feature,kind,item)
                DO UPDATE SET item=excluded.item"""),
                key,
            )
            row = (
                await conn.execute(
                    text("""SELECT payload, expires FROM jw_coordination
                    WHERE tenant=:tenant AND feature=:feature
                      AND kind=:kind AND item=:item"""),
                    key,
                )
            ).one()
            now = await self._now(conn)
            state = json.loads(row.payload) if row.expires > now else {}
            yield conn, now, state
            if state:
                # A replay must not extend the original retention deadline.
                expires = (
                    row.expires
                    if kind == "request" and row.expires > now
                    else now + ttl
                )
                await conn.execute(
                    text("""UPDATE jw_coordination
                        SET payload=:payload, expires=:expiry
                        WHERE tenant=:tenant AND feature=:feature
                          AND kind=:kind AND item=:item"""),
                    {
                        **key,
                        "payload": json.dumps(state, allow_nan=False),
                        "expiry": expires,
                    },
                )
            else:
                await conn.execute(
                    text("""DELETE FROM jw_coordination
                        WHERE tenant=:tenant AND feature=:feature
                          AND kind=:kind AND item=:item"""),
                    key,
                )

    async def once(
        self,
        tenant: str,
        feature: str,
        key: str,
        payload: dict[str, Any],
        mutation: Callable[[AsyncConnection], Awaitable[dict[str, Any]]],
        *,
        ttl: float = 86400,
    ) -> dict[str, Any]:
        """Replay committed JSON results. Use only this transaction."""
        digest = hashlib.sha256(canonical_json(payload).encode()).hexdigest()
        async with self._locked(tenant, feature, "request", key, ttl) as (
            conn,
            _,
            state,
        ):
            if state:
                if state["digest"] != digest:
                    raise Batch01ConflictError(
                        "Idempotency key reused with different input"
                    )
                return state["result"]
            result = await mutation(conn)
            state.update(digest=digest, result=result)
            return result

    async def allow(
        self,
        tenant: str,
        feature: str,
        *,
        capacity: float = 60,
        refill: float = 2,
        cost: float = 1,
    ) -> bool:
        """Debit a shared per-tenant token bucket, expiring only when fully refilled."""
        _positive(capacity, refill, cost)
        async with self._locked(
            tenant, feature, "bucket", "tokens", capacity / refill
        ) as (_, now, state):
            tokens = min(
                capacity,
                state.get("tokens", capacity)
                + max(0, now - state.get("last", now)) * refill,
            )
            allowed = tokens >= cost
            state.update(tokens=tokens - cost if allowed else tokens, last=now)
            return allowed

    async def circuit_open(
        self,
        tenant: str,
        feature: str,
        *,
        failure: bool | None = None,
        threshold: int = 5,
        window: float = 30,
    ) -> bool:
        """Read the breaker or record a failure (True) or recovery (False)."""
        if type(threshold) is not int:
            raise ValueError("Threshold must be a positive integer")
        _positive(threshold, window)
        async with self._locked(tenant, feature, "circuit", "failures", window) as (
            _,
            now,
            state,
        ):
            failures = [t for t in state.get("times", []) if t > now - window]
            if failure is True:
                failures.append(now)
            elif failure is False:
                failures.clear()
            state.clear()
            if failures:
                state["times"] = failures[-threshold:]
            return len(failures) >= threshold
