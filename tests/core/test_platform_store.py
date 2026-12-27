"""Concurrency and migration contracts shared by SQLite and PostgreSQL CI."""

import asyncio
import os
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from openjarvis.core.batch1._shared import Batch01ConflictError
from openjarvis.server.platform_store import PlatformStore


@pytest.fixture()
def database(tmp_path):
    return os.environ.get("JW_TEST_DATABASE_URL", f"sqlite:///{tmp_path}/store.db")


@pytest.mark.asyncio
async def test_concurrent_migrations_and_failed_ddl(database):
    first, second = PlatformStore(database), PlatformStore(database)
    try:
        schema = [("fixture/v1", ("CREATE TABLE jw_fixture (id INTEGER)",))]
        await asyncio.gather(first.migrate(schema), second.migrate(schema))
        with pytest.raises(ValueError, match="Changed migration"):
            await first.migrate([("fixture/v1", ("SELECT 1",))])
        with pytest.raises(DBAPIError):
            await first.migrate(
                [("bad", ("CREATE TABLE jw_bad (id INTEGER)", "INVALID"))]
            )
        async with second.transaction() as conn:
            await conn.execute(text("CREATE TABLE jw_bad (id INTEGER)"))
            await conn.execute(text("DROP TABLE jw_bad"))
    finally:
        await first.close()
        await second.close()


@pytest.mark.asyncio
async def test_two_workers_replay_rollback_and_isolation(database):
    a, b = PlatformStore(database), PlatformStore(database)
    tenant = uuid.uuid4().hex
    await a.migrate([("test/jobs", ("CREATE TABLE jw_jobs (tenant TEXT NOT NULL)",))])
    calls = 0

    async def persist(conn):
        nonlocal calls
        calls += 1
        await conn.execute(
            text("INSERT INTO jw_jobs VALUES (:tenant)"), {"tenant": tenant}
        )
        return {"id": calls}

    async def fail(conn):
        await persist(conn)
        raise RuntimeError("abort")

    try:
        with pytest.raises(RuntimeError, match="abort"):
            await a.once(tenant, "f1", "k", {}, fail)
        results = await asyncio.gather(
            *(s.once(tenant, "f1", "k", {}, persist) for s in [a, b] * 4)
        )
        assert results == [{"id": 2}] * 8
        async with b.transaction() as conn:
            assert (
                await conn.scalar(
                    text("SELECT COUNT(*) FROM jw_jobs WHERE tenant=:t"), {"t": tenant}
                )
                == 1
            )
        with pytest.raises(Batch01ConflictError):
            await a.once(tenant, "f1", "k", {"changed": 1}, persist)
        assert await b.once(tenant + "b", "f1", "k", {}, persist) == {"id": 3}
        assert await a.once(tenant, "f2", "k", {}, persist) == {"id": 4}
        async with a.transaction() as conn:
            await conn.execute(
                text(
                    "UPDATE jw_coordination SET expires=0 "
                    "WHERE tenant=:t AND feature='f1'"
                ),
                {"t": tenant},
            )
        assert await b.prune() >= 1
        assert await b.once(tenant, "f1", "k", {}, persist) == {"id": 5}
    finally:
        await a.close()
        await b.close()


@pytest.mark.asyncio
async def test_workers_share_limits_and_breaker(database):
    a, b = PlatformStore(database), PlatformStore(database)
    t = uuid.uuid4().hex
    try:
        await a.migrate()
        outcomes = await asyncio.gather(
            *(s.allow(t, "f1", capacity=2, refill=0.01) for s in [a, b] * 4)
        )
        assert sum(outcomes) == 2
        assert await b.allow(t, "f2")
        assert not await a.circuit_open(t, "f1", failure=True, threshold=2)
        assert await b.circuit_open(t, "f1", failure=True, threshold=2)
        assert not await b.circuit_open(t + "2", "f1", threshold=2)
        assert not await a.circuit_open(t, "f1", failure=False, threshold=2)
        assert not await b.circuit_open(t, "f1", threshold=2)
        for cost in (0, -1, float("nan"), float("inf")):
            with pytest.raises(ValueError):
                await a.allow(t, "f1", cost=cost)
    finally:
        await a.close()
        await b.close()


def test_reject_other_dialects():
    with pytest.raises(ValueError):
        PlatformStore("mysql://localhost/test")


@pytest.mark.asyncio
async def test_replay_preserves_original_expiry(database):
    store = PlatformStore(database)
    tenant = uuid.uuid4().hex

    async def create(conn):
        return {"status": "committed"}

    async def deadline():
        async with store.transaction() as conn:
            return await conn.scalar(
                text("SELECT expires FROM jw_coordination WHERE tenant=:t"),
                {"t": tenant},
            )

    try:
        await store.migrate()
        await store.once(tenant, "f2", "r", {}, create, ttl=60)
        first = await deadline()
        await store.once(tenant, "f2", "r", {}, create, ttl=600)
        assert first is not None and first == await deadline()
        with pytest.raises(ValueError, match="integer"):
            await store.circuit_open(tenant, "f2", threshold=1.5)
    finally:
        await store.close()
