"""Exercise real migrations and two ASGI workers on disk and CI PostgreSQL."""

import os
import secrets
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_database import RepositoryDatabase
from openjarvis.server.platform_routes import install_platform


@pytest.fixture()
def repository_db(tmp_path):
    db = RepositoryDatabase(
        tmp_path / "feature.db", url=os.getenv("JW_TEST_DATABASE_URL")
    )
    try:
        yield db
    finally:
        db.close()


@pytest.fixture()
def exercise_feature(tmp_path, monkeypatch, repository_db):
    monkeypatch.setenv("OPENJARVIS_SIGNING_SECRET", secrets.token_urlsafe(48))
    url = os.getenv("JW_TEST_DATABASE_URL")
    if url is None:
        monkeypatch.delenv("DATABASE_URL", raising=False)
    else:
        monkeypatch.setenv("DATABASE_URL", url)

    def exercise(number, route, payload, changed, *, inspect=None):
        migration = Path(__file__).resolve().parents[3] / (
            f"migrations/features/r38_f{number:02d}.sql"
        )
        with repository_db.transaction("platform:schema") as conn:
            conn.executescript(migration.read_text(encoding="utf-8"))
        apps = [FastAPI(), FastAPI()]
        for app in apps:
            app.state.platform_db_path = tmp_path / "feature.db"
            install_platform(app)
        with ExitStack() as stack:
            clients = [stack.enter_context(TestClient(app)) for app in apps]
            auth = apps[0].state.platform_auth_guard.repo
            tenant = uuid.uuid4().hex

            def headers(owner, role):
                key = auth.create_api_key(
                    tenant_id=owner, actor_id="actor", roles=[role]
                )
                return {"X-API-Key": key, "Idempotency-Key": "shared"}

            writer = headers(tenant, "writer")
            reader = headers(tenant, "reader")
            outsider = headers(uuid.uuid4().hex, "writer")
            a, b = clients
            assert a.post(route, json=payload).status_code == 401
            assert b.post(route, json=payload, headers=reader).status_code == 403

            def submit(client):
                return client.post(route, json=payload, headers=writer)

            with ThreadPoolExecutor(max_workers=2) as pool:
                pair = list(pool.map(submit, clients))
            assert sorted(r.status_code for r in pair) == [200, 201], [
                r.text for r in pair
            ]
            assert (
                b.post(route, json={**payload, **changed}, headers=writer).status_code
                == 409
            )
            assert b.post(route, json=payload, headers=outsider).status_code == 201
            assert a.get(route, headers=reader).status_code == 200
            if inspect:
                inspect(a, writer, pair[0].json())
            auth.revoke_api_key(writer["X-API-Key"])
            assert b.get(route, headers=writer).status_code == 401
        if url and url.startswith("postgres"):
            assert not (tmp_path / "feature.db").exists()

    return exercise
