"""F01 migration, scoped authorization and cross-worker replay."""

from openjarvis.server.batch1_f01_routes import ROUTE_PREFIX


def test_concurrent_http_contract(exercise_feature):
    exercise_feature(
        1, ROUTE_PREFIX, {"query": "explain database locks"}, {"priority": "quality"}
    )


def test_dispatch_claim_is_durable(repository_db):
    from uuid import uuid4

    import pytest

    from openjarvis.core.batch1._shared import Batch01ConflictError
    from openjarvis.core.batch1.f01_learned_router import (
        LearnedRouterRepository,
        RouteCreateRequest,
        RouteUpdateRequest,
    )

    a, b = (
        LearnedRouterRepository(repository_db),
        LearnedRouterRepository(repository_db),
    )
    owner = uuid4().hex
    row, _ = a.create(
        tenant_id=owner,
        idempotency_key="item",
        payload=RouteCreateRequest(query="hello"),
    )
    item = row["id"]
    a.dispatch_transition(owner, item, 1, "DISPATCHING")
    with pytest.raises(Batch01ConflictError):
        b.dispatch_transition(owner, item, 1, "DISPATCHING")
    b.dispatch_transition(owner, item, 2, "DEGRADED", 20.0)
    assert a.get_by_id(item)["status"] == "DEGRADED"
    b.update(
        tenant_id=owner,
        item_id=item,
        payload=RouteUpdateRequest(expected_version=3, status="ROUTED"),
    )
    with pytest.raises(Batch01ConflictError):
        a.dispatch_transition(owner, item, 4, "DISPATCHING")


def test_configured_engine_dispatch_only_once(tmp_path, monkeypatch):
    import httpx
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from openjarvis.core.platform_auth import SQLiteAuthRepository
    from openjarvis.engine.openai_compat_engines import OpenAICompatEngine
    from openjarvis.server.batch1_f01_routes import router

    monkeypatch.setenv("OPENJARVIS_SIGNING_SECRET", "a" * 48)
    db = tmp_path / "auth.db"
    auth = SQLiteAuthRepository(db)
    app = FastAPI()
    app.include_router(router)
    app.state.platform_db_path = db
    key = auth.create_api_key(tenant_id="tenant1", actor_id="user")
    headers = {"X-API-Key": key, "Idempotency-Key": "r1"}
    calls = []

    def upstream(request):
        calls.append(request.url.path)
        return httpx.Response(
            200,
            text='data: {"choices":[{"delta":{"content":"output"}}]}\n\n'
            "data: [DONE]\n\n",
        )

    engine = OpenAICompatEngine(host="http://127.0.0.1")
    engine._async_transport = httpx.MockTransport(upstream)
    try:
        with TestClient(app) as client:
            decision = client.post(
                ROUTE_PREFIX, headers=headers, json={"query": "hello"}
            ).json()["item"]
            url = f"{ROUTE_PREFIX}/{decision['id']}/dispatch"
            assert client.post(url, headers=headers).status_code == 503
            app.state.engine = engine
            app.state.model = decision["selected_model"]
            app.state.engine_name = "vllm"
            result = client.post(url, headers=headers)
            assert result.status_code == 200 and result.json()["content"] == "output"
            assert client.post(url, headers=headers).status_code == 409
            assert calls == ["/v1/chat/completions"]
    finally:
        engine._client.close()
        auth.close()


def test_orphaned_claim_is_quarantined_without_redelivery(
    repository_db, exercise_feature
):
    import pytest

    from openjarvis.core.batch1._shared import Batch01ConflictError
    from openjarvis.core.batch1.f01_learned_router import (
        ENTITY_F01,
        LearnedRouterRepository,
    )

    def inspect(client, headers, response):
        item = response["item"]
        owner, key = item["tenant_id"], item["id"]
        path = f"{ROUTE_PREFIX}/{key}"
        url = path + "/dispatch/reconcile"
        repo = LearnedRouterRepository(repository_db)
        assert client.post(url).status_code == 401
        assert client.post(url, headers=headers).status_code == 409
        repo.dispatch_transition(owner, key, 1, "DISPATCHING")
        assert client.post(url, headers=headers).status_code == 409
        with repository_db.transaction("f01:" + owner) as conn:
            conn.execute(
                f"UPDATE {ENTITY_F01} SET updated_at=updated_at-200 WHERE id=?", (key,)
            )
        for _ in range(2):
            result = client.post(url, headers=headers)
            assert result.status_code == 200
            assert result.json() == {"route_id": key, "status": "UNCERTAIN"}
        row = repo.get_by_id(key)
        assert row["version"] == 3 and row["status"] == "UNCERTAIN"
        assert client.delete(path, headers=headers).status_code == 409
        with pytest.raises(Batch01ConflictError):
            repo.dispatch_transition(owner, key, 2, "COMPLETED", 50)
        with pytest.raises(Batch01ConflictError):
            repo.dispatch_transition(owner, key, 3, "DISPATCHING")
        with repository_db.transaction() as conn:
            assert (
                conn.execute(
                    "SELECT outcome FROM jw_f01_dispatches WHERE route_id=?", (key,)
                ).fetchone()["outcome"]
                == "UNCERTAIN"
            )

    exercise_feature(
        1, ROUTE_PREFIX, {"query": "hello"}, {"query": "different"}, inspect=inspect
    )


def test_learning_imports_do_not_hold_writer_lock(tmp_path, monkeypatch):
    """A cold learning package can load optional training dependencies."""
    import builtins
    import sqlite3
    from contextlib import closing

    from openjarvis.core.batch1.f01_learned_router import (
        LearnedRouterRepository,
        RouteCreateRequest,
    )

    path = tmp_path / "cold-router.db"
    repo = LearnedRouterRepository(path)
    original = builtins.__import__
    observed = set()

    def check_lock(name, *args, **kwargs):
        if name in {
            "openjarvis.learning.routing._utils",
            "openjarvis.learning.routing.learned_router",
        }:
            # A second process must be able to write during the slow import.
            with closing(sqlite3.connect(path, timeout=0)) as other:
                other.execute("BEGIN IMMEDIATE")
                other.rollback()
            observed.add(name)
        return original(name, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(builtins, "__import__", check_lock)
        row, created = repo.create(
            tenant_id="tenant",
            idempotency_key="cold",
            payload=RouteCreateRequest(query="hello", priority="balanced"),
        )
    assert created and row["status"] == "ROUTED"
    assert "openjarvis.learning.routing.learned_router" in observed
