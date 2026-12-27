"""Database parity is exercised on local SQLite and the CI PostgreSQL service."""

import os
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest

from openjarvis.core.platform_auth import SQLiteAuthRepository
from openjarvis.core.platform_database import RepositoryDatabase


@pytest.fixture
def databases(tmp_path):
    url = os.environ.get("JW_TEST_DATABASE_URL")
    pair = [RepositoryDatabase(tmp_path / "shared.db", url=url) for _ in range(2)]
    try:
        yield pair
    finally:
        for db in pair:
            db.close()


def test_credentials_follow_database_and_revocation(databases):
    a, b = [SQLiteAuthRepository(db) for db in databases]
    tenant = uuid.uuid4().hex
    key = a.create_api_key(tenant_id=tenant, actor_id="alice")
    token = a.create_session_and_membership(tenant_id=tenant, actor_id="alice")
    assert b.lookup_api_key(key).tenant_id == tenant
    assert b.lookup_session(token, tenant).actor_id == "alice"
    assert b.lookup_session(token, "other") is None
    b.revoke_session(token)
    b.revoke_api_key(key)
    assert a.lookup_session(token, tenant) is None
    assert a.lookup_api_key(key) is None
    a.close()
    assert not databases[0].closed


def test_concurrent_mutations_and_rollback(databases):
    first, other = databases
    item = uuid.uuid4().hex + "'?%"
    with first.transaction("schema") as conn:
        conn.executescript(
            "CREATE TABLE IF NOT EXISTS jw_counter (id TEXT PRIMARY KEY, n INTEGER);"
            "CREATE INDEX IF NOT EXISTS jw_n ON jw_counter(n);"
        )
        conn.execute("INSERT INTO jw_counter VALUES (?, ?)", (item, 0))

    def increment(db, *, abort=False):
        with db.transaction(item) as conn:
            row = conn.execute(
                "SELECT n FROM jw_counter WHERE id=?", (item,)
            ).fetchone()
            conn.execute("UPDATE jw_counter SET n=? WHERE id=?", (row["n"] + 1, item))
            if abort:
                raise RuntimeError("abort")

    with pytest.raises(RuntimeError, match="abort"):
        increment(other, abort=True)
    with ThreadPoolExecutor(max_workers=4) as workers:
        list(workers.map(increment, databases * 6))
    with first.transaction() as conn:
        row = conn.execute("SELECT n FROM jw_counter WHERE id=?", (item,)).fetchone()
        assert row["n"] == 12
        with pytest.raises(ValueError, match="bind count"):
            conn.execute("SELECT 1", (item,))


def test_expiration_boundary_and_invalid_identity(databases, monkeypatch):
    auth = SQLiteAuthRepository(databases[0])
    monkeypatch.setattr("openjarvis.core.platform_auth.time.time", lambda: 20)
    key = auth.create_api_key(tenant_id="t", actor_id="a", expires_in_seconds=0)
    session = auth.create_session_and_membership(
        tenant_id="t", actor_id="a", ttl_seconds=0
    )
    assert auth.lookup_api_key(key) is None
    assert auth.lookup_session(session, "t") is None
    for tenant, roles in [(" ", ["admin"]), ("a", ["unknown"]), ("a", [])]:
        with pytest.raises(ValueError):
            auth.create_api_key(tenant_id=tenant, actor_id="u", roles=roles)


def test_configuration_and_shutdown(tmp_path, monkeypatch):
    file = tmp_path / "chosen.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{file}")
    db = RepositoryDatabase.configured(tmp_path / "other")
    assert db.path == file and file.is_file()
    db.close()
    with pytest.raises(RuntimeError, match="closed"), db.transaction():
        pytest.fail("closed database accepted work")
    for url in ("mysql://localhost/db", "sqlite://", "sqlite:///:memory:"):
        with pytest.raises(ValueError):
            RepositoryDatabase(file, url=url)


def test_concurrent_schema_startup_cannot_interleave_writes(databases):
    first, second = databases
    if first.pool is not None:
        with first.transaction("f27:tenant"), second.pool.connection() as observer:
            # A second writer can proceed, but index creation must wait.
            assert observer.execute(
                "SELECT pg_try_advisory_xact_lock_shared(382002) AS ok"
            ).fetchone()["ok"]
            assert not observer.execute(
                "SELECT pg_try_advisory_xact_lock(382002) AS ok"
            ).fetchone()["ok"]
        with first.transaction("platform:schema"), second.pool.connection() as observer:
            assert not observer.execute(
                "SELECT pg_try_advisory_xact_lock_shared(382002) AS ok"
            ).fetchone()["ok"]
    else:
        import sqlite3
        from contextlib import closing

        with (
            first.transaction("platform:schema"),
            closing(sqlite3.connect(second.path, timeout=0)) as observer,
            pytest.raises(sqlite3.OperationalError, match="locked"),
        ):
            observer.execute("BEGIN IMMEDIATE")
