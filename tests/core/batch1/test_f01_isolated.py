"""Isolated regression tests for R38-F01 (Batch 01)."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from time import sleep
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch1 import f01_learned_router as router_core
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch1_f01_routes import (
    ROUTE_PREFIX as F01_PREFIX,
)
from openjarvis.server.batch1_f01_routes import (
    router as f01_router,
)


def _hdr(api_key: str, idem: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {api_key}"}
    if idem is not None:
        h["Idempotency-Key"] = idem
    return h


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, Any]:
    db_path = tmp_path / "batch1.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    secret = "test-signing-secret-0123456789abcdef0123456789abcdef"
    guard = PlatformAuthGuard(auth_repo, signing_secret=secret)

    alpha_admin = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice-admin",
        roles=["admin"],
    )
    alpha_reader = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice-reader",
        roles=["reader"],
    )
    beta_admin = auth_repo.create_api_key(
        tenant_id="tenant-beta",
        actor_id="bob-admin",
        roles=["admin"],
    )

    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.include_router(f01_router)

    client = TestClient(app)
    return {
        "client": client,
        "alpha_admin": alpha_admin,
        "alpha_reader": alpha_reader,
        "beta_admin": beta_admin,
    }


def test_f01_crud_idempotency_optimistic_lock_and_tenant_isolation(
    env: dict[str, Any],
) -> None:
    client: TestClient = env["client"]
    alpha_admin: str = env["alpha_admin"]
    alpha_reader: str = env["alpha_reader"]
    beta_admin: str = env["beta_admin"]

    # Reader blocked on write
    r_denied = client.post(
        F01_PREFIX,
        headers=_hdr(alpha_reader, "k-denied"),
        json={"query": "hello", "priority": "cost"},
    )
    assert r_denied.status_code == 403

    # Create (201)
    r1 = client.post(
        F01_PREFIX,
        headers=_hdr(alpha_admin, "k-f01-1"),
        json={"query": "def fib(n): return n", "priority": "quality"},
    )
    assert r1.status_code == 201
    item = r1.json()["item"]
    item_id = item["id"]
    assert item["selected_provider"] == "anthropic"
    assert r1.json()["event"]["specversion"] == "1.0"

    # Idempotent replay (200)
    r2 = client.post(
        F01_PREFIX,
        headers=_hdr(alpha_admin, "k-f01-1"),
        json={"query": "def fib(n): return n", "priority": "quality"},
    )
    assert r2.status_code == 200
    assert r2.json()["item"]["id"] == item_id

    # Idempotency conflict (409)
    r_conf = client.post(
        F01_PREFIX,
        headers=_hdr(alpha_admin, "k-f01-1"),
        json={"query": "different payload", "priority": "cost"},
    )
    assert r_conf.status_code == 409

    # Optimistic lock conflict (409) and valid update (200)
    r_bad_ver = client.put(
        f"{F01_PREFIX}/{item_id}",
        headers=_hdr(alpha_admin),
        json={"expected_version": 99, "status": "COMPLETED"},
    )
    assert r_bad_ver.status_code == 409

    r_upd = client.put(
        f"{F01_PREFIX}/{item_id}",
        headers=_hdr(alpha_admin),
        json={"expected_version": 1, "status": "COMPLETED"},
    )
    assert r_upd.status_code == 200
    assert r_upd.json()["item"]["version"] == 2

    # Cross-tenant read & delete denied (403)
    assert (
        client.get(f"{F01_PREFIX}/{item_id}", headers=_hdr(beta_admin)).status_code
        == 403
    )
    assert (
        client.delete(f"{F01_PREFIX}/{item_id}", headers=_hdr(beta_admin)).status_code
        == 403
    )

    # Delete & non-resurrection (404)
    assert (
        client.delete(f"{F01_PREFIX}/{item_id}", headers=_hdr(alpha_admin)).status_code
        == 200
    )
    assert (
        client.get(f"{F01_PREFIX}/{item_id}", headers=_hdr(alpha_admin)).status_code
        == 404
    )


def _completed_event(response) -> dict[str, Any]:
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    started, completed = response.text.strip().split("\n\n")
    assert started.splitlines() == [
        "event: started",
        'data: {"feature": "R38-F01"}',
    ]
    event, data = completed.splitlines()
    assert event == "event: completed"
    assert data.startswith("data: ")
    return json.loads(data.removeprefix("data: "))


def test_f01_stream_without_key_creates_independent_decisions(env) -> None:
    client = env["client"]
    headers = _hdr(env["alpha_admin"])
    first = client.post(
        f"{F01_PREFIX}/stream", headers=headers, json={"query": "write a function"}
    )
    second = client.post(
        f"{F01_PREFIX}/stream", headers=headers, json={"query": "summarize these notes"}
    )
    first_id = _completed_event(first)["id"]
    second_id = _completed_event(second)["id"]
    assert first_id != second_id
    assert client.get(f"{F01_PREFIX}/{first_id}", headers=headers).status_code == 200
    assert client.get(f"{F01_PREFIX}/{second_id}", headers=headers).status_code == 200


def test_f01_stream_replays_explicit_key_and_reports_conflict(env) -> None:
    client = env["client"]
    headers = _hdr(env["alpha_admin"], "explicit-stream-key")
    url = f"{F01_PREFIX}/stream"
    body = {"query": "write a function"}
    original = _completed_event(client.post(url, headers=headers, json=body))
    replay = _completed_event(client.post(url, headers=headers, json=body))
    assert original["id"] == replay["id"]
    conflict = client.post(url, headers=headers, json={"query": "summarize notes"})
    assert conflict.status_code == 409
    assert conflict.json()["detail"]["code"] == "IDEMPOTENCY_CONFLICT"


def test_f01_balanced_routing_learns_only_from_own_tenant(env) -> None:
    client = env["client"]
    alpha = env["alpha_admin"]
    beta = env["beta_admin"]
    query = "Review the design and explain the tradeoffs. " * 40
    before = client.post(
        F01_PREFIX,
        headers=_hdr(alpha, "before-history"),
        json={"query": query, "priority": "balanced"},
    )
    assert before.status_code == 201
    assert before.json()["item"]["selected_provider"] == "anthropic"
    for n in range(5):
        sample = client.post(
            F01_PREFIX,
            headers=_hdr(alpha, f"history-{n}"),
            json={"query": f"{query}{n}", "priority": "cost"},
        )
        assert sample.status_code == 201
        item = sample.json()["item"]
        assert item["selected_provider"] == "local-vllm"
        finished = client.put(
            f"{F01_PREFIX}/{item['id']}",
            headers=_hdr(alpha),
            json={"expected_version": item["version"], "status": "COMPLETED"},
        )
        assert finished.status_code == 200

    def select(key, priority, idem):
        response = client.post(
            F01_PREFIX,
            headers=_hdr(key, idem),
            json={"query": query, "priority": priority},
        )
        assert response.status_code == 201
        return response.json()["item"]["selected_provider"]

    assert select(alpha, "balanced", "balanced") == "local-vllm"
    replay = client.post(
        F01_PREFIX,
        headers=_hdr(alpha, "before-history"),
        json={"query": query, "priority": "balanced"},
    )
    assert replay.status_code == 200
    assert replay.json()["item"] == before.json()["item"]
    assert select(beta, "balanced", "balanced") == "anthropic"
    assert select(alpha, "quality", "quality") == "anthropic"

    env["client"].app.state.batch1_f01_repo.set_tenant_degraded("tenant-alpha", True)
    assert select(alpha, "balanced", "degraded") == "local-ollama"


def test_f01_control_console_payload_matches_route_schema(env) -> None:
    client = env["client"]
    actor = env["alpha_admin"]
    legacy = client.post(
        F01_PREFIX,
        headers=_hdr(actor, "legacy-form"),
        json={"name": "Review notes", "status": "active", "config": {}},
    )
    assert legacy.status_code == 422

    created = client.post(
        F01_PREFIX,
        headers=_hdr(actor, "model-router-form"),
        json={
            "query": "Review notes",
            "priority": "balanced",
            "max_latency_ms": 2500,
            "allow_offline_fallback": False,
        },
    )
    assert created.status_code == 201
    item = created.json()["item"]
    updated = client.put(
        f"{F01_PREFIX}/{item['id']}",
        headers=_hdr(actor),
        json={"status": "COMPLETED", "expected_version": item["version"]},
    )
    assert updated.status_code == 200
    assert updated.json()["item"]["status"] == "COMPLETED"
    assert updated.json()["item"]["version"] == item["version"] + 1


@pytest.mark.parametrize("different_payloads", [False, True])
def test_f01_concurrent_create_across_workers(env, monkeypatch, different_payloads):
    first, second = _independent_clients(env)
    start = Barrier(2)
    score = router_core.score_and_select_model

    def slow_score(*args, **kwargs):
        # Widen the interval after the idempotency lookup and before INSERT.
        sleep(0.2)
        return score(*args, **kwargs)

    monkeypatch.setattr(router_core, "score_and_select_model", slow_score)
    headers = _hdr(env["alpha_admin"], "concurrent-create")

    def create(client, query):
        start.wait(timeout=5)
        return client.post(
            F01_PREFIX, headers=headers, json={"query": query, "priority": "cost"}
        )

    with ThreadPoolExecutor(max_workers=2) as workers:
        a = workers.submit(create, first, "Review notes")
        b = workers.submit(
            create, second, "Extract actions" if different_payloads else "Review notes"
        )
        replies = sorted([a.result(), b.result()], key=lambda r: r.status_code)
    assert {reply.status_code for reply in replies} == (
        {201, 409} if different_payloads else {200, 201}
    )
    body = replies[0].json()
    if different_payloads:
        assert replies[1].json()["detail"]["code"] == "IDEMPOTENCY_CONFLICT"
    else:
        assert body["created"] is False
        assert body["item"] == replies[1].json()["item"]
    items = first.get(F01_PREFIX, headers=headers).json()["items"]
    assert len(items) == 1


def test_f01_concurrent_updates_cannot_both_claim_the_same_version(env, monkeypatch):
    first, second = _independent_clients(env)
    headers = _hdr(env["alpha_admin"], "version-race")
    created = first.post(F01_PREFIX, headers=headers, json={"query": "Review notes"})
    assert created.status_code == 201
    item = created.json()["item"]
    url = f"{F01_PREFIX}/{item['id']}"
    start = Barrier(2)
    checksum = router_core.sha256_hex

    def slow_checksum(value):
        # Widen the interval after the version read and before UPDATE.
        sleep(0.2)
        return checksum(value)

    monkeypatch.setattr(router_core, "sha256_hex", slow_checksum)

    def update(client, status):
        start.wait(timeout=5)
        return client.put(
            url, headers=headers, json={"expected_version": 1, "status": status}
        )

    with ThreadPoolExecutor(max_workers=2) as workers:
        a = workers.submit(update, first, "COMPLETED")
        b = workers.submit(update, second, "ARCHIVED")
        winner, loser = sorted([a.result(), b.result()], key=lambda r: r.status_code)
    assert winner.status_code == 200
    assert loser.status_code == 409
    assert loser.json()["detail"]["code"] == "VERSION_CONFLICT"
    result = first.get(url, headers=headers).json()["item"]
    assert result == winner.json()["item"]
    assert result["version"] == 2
    assert result["audit_checksum"] == checksum(
        f"{item['audit_checksum']}:{result['status']}:{result['selected_model']}:2"
    )


def _independent_clients(env):
    app = env["client"].app
    second = FastAPI()
    second.state.platform_auth_guard = app.state.platform_auth_guard
    for worker in (app, second):
        worker.state.batch1_f01_repo = router_core.LearnedRouterRepository(
            app.state.platform_db_path
        )
    second.include_router(f01_router)
    return env["client"], TestClient(second)


def test_timeout_quarantines_the_charge_and_survives_restart(env):
    import asyncio

    client = env["client"]
    state = client.app.state
    headers = _hdr(env["alpha_admin"], "lost-reply")
    payload = {"query": "hello", "priority": "cost", "max_latency_ms": 50}
    item = client.post(F01_PREFIX, headers=headers, json=payload).json()["item"]
    path = f"{F01_PREFIX}/{item['id']}"
    calls = []

    class InterruptedEngine:
        async def stream(self, messages, **kwargs):
            calls.append(kwargs["model"])
            yield "partial"
            await asyncio.Event().wait()

    state.engine = InterruptedEngine()
    state.engine_name = "vllm"
    state.model = item["selected_model"]
    assert client.post(path + "/dispatch", headers=headers).status_code == 504
    state.batch1_f01_repo = router_core.LearnedRouterRepository(state.platform_db_path)
    replay = client.post(F01_PREFIX, headers=headers, json=payload)
    assert replay.status_code == 200
    saved = replay.json()["item"]
    assert saved["status"] == "UNCERTAIN" and saved["version"] == 3
    assert saved["audit_checksum"] != item["audit_checksum"]
    assert client.post(path + "/dispatch", headers=headers).status_code == 409
    assert client.delete(path, headers=headers).status_code == 409
    edit = {"status": "ROUTED", "expected_version": 3}
    assert client.put(path, headers=headers, json=edit).status_code == 409
    assert client.post(path + "/dispatch/reconcile", headers=headers).status_code == 200
    assert calls == [state.model]


def test_local_only_never_selects_cloud_and_replay_keeps_legacy_keys(env):
    client = env["client"]
    request = {"query": "explain this architecture " * 40, "priority": "quality"}
    headers = _hdr(env["alpha_admin"], "on-device")
    local = client.post(
        F01_PREFIX, headers=headers, json={**request, "local_only": True}
    )
    assert local.status_code == 201
    decision = local.json()["item"]
    assert decision["selected_provider"] == "local-vllm"
    assert client.post(F01_PREFIX, headers=headers, json=request).status_code == 409

    old = _hdr(env["alpha_admin"], "legacy")
    cloud = client.post(F01_PREFIX, headers=old, json=request).json()["item"]
    assert cloud["selected_provider"] == "anthropic"
    assert "local_only" not in json.loads(cloud["payload_json"])
    replay = client.post(F01_PREFIX, headers=old, json={**request, "local_only": False})
    assert replay.status_code == 200 and replay.json()["item"] == cloud


def test_failed_dispatches_open_tenant_fallback_across_workers(env):
    client = env["client"]
    state = client.app.state
    alpha, beta = env["alpha_admin"], env["beta_admin"]
    request = {"query": "hello", "priority": "cost"}
    calls = []

    class FailingEngine:
        async def stream(self, messages, **kwargs):
            calls.append(kwargs["model"])
            yield "partial"
            raise ConnectionError("transport closed")

    state.engine = FailingEngine()
    state.engine_name = "vllm"
    state.model = "llama-3.1-8b-instruct"
    for i in range(5):
        headers = _hdr(alpha, f"incident-{i}")
        item = client.post(F01_PREFIX, headers=headers, json=request).json()["item"]
        url = f"{F01_PREFIX}/{item['id']}/dispatch"
        assert client.post(url, headers=headers).status_code == 502
    state.batch1_f01_repo = router_core.LearnedRouterRepository(state.platform_db_path)
    disabled = client.post(
        F01_PREFIX,
        headers=_hdr(alpha, "restricted"),
        json={**request, "allow_offline_fallback": False},
    )
    assert disabled.status_code == 400
    assert "OWN04_PROVIDER_UNAVAILABLE" in disabled.text
    headers = _hdr(alpha, "fallback")
    fallback = client.post(F01_PREFIX, headers=headers, json=request).json()["item"]
    assert fallback["selected_provider"] == "local-ollama"
    assert fallback["degraded_fallback_used"] == 1
    other = client.post(F01_PREFIX, headers=_hdr(beta, "fallback"), json=request)
    assert other.json()["item"]["selected_provider"] == "local-vllm"

    class OfflineEngine:
        engine_id = "ollama"
        _host = "http://localhost:11434"

        async def stream(self, messages, **kwargs):
            calls.append(kwargs["model"])
            yield "local answer"

    url = f"{F01_PREFIX}/{fallback['id']}/dispatch"
    assert client.post(url, headers=headers).status_code == 503
    state.engine = OfflineEngine()
    state.engine_name = "ollama"
    state.model = fallback["selected_model"]
    assert client.post(url, headers=headers).json()["content"] == "local answer"
    assert client.post(url, headers=headers).status_code == 409
    assert calls == ["llama-3.1-8b-instruct"] * 5 + ["qwen2.5:7b-instruct"]


def test_local_only_checks_the_configured_endpoint_before_claiming(env):
    client = env["client"]
    state = client.app.state
    headers = _hdr(env["alpha_admin"], "private")
    payload = {"query": "private query", "local_only": True}
    created = client.post(F01_PREFIX, headers=headers, json=payload).json()["item"]
    url = f"{F01_PREFIX}/{created['id']}/dispatch"
    calls = []

    class ConfiguredEngine:
        engine_id = "vllm"
        _host = "https://inference.example.org"

        async def stream(self, messages, **kwargs):
            calls.append(messages[0].content)
            yield "private response"

    state.engine = ConfiguredEngine()
    state.model = created["selected_model"]
    state.engine_name = "vllm"
    assert client.post(url, headers=headers).status_code == 503
    assert calls == []
    state.engine._host = "http://127.0.0.1:8000"
    assert client.post(url, headers=headers).status_code == 200
    assert calls == [payload["query"]]


def test_dispatch_recovery_is_scoped_paged_and_excludes_prompts(env):
    client = env["client"]
    admin = _hdr(env["alpha_admin"])
    endpoint = f"{F01_PREFIX}/dispatch/unresolved"
    first, second, other, completed = [
        client.post(
            F01_PREFIX,
            headers=_hdr(env[actor], key),
            json={"query": "sensitive text", "priority": "cost"},
        ).json()["item"]
        for actor, key in (
            ("alpha_admin", "unconfirmed"),
            ("alpha_admin", "active"),
            ("beta_admin", "other"),
            ("alpha_admin", "done"),
        )
    ]
    repo = client.app.state.batch1_f01_repo
    for row in (first, second, other, completed):
        repo.dispatch_transition(row["tenant_id"], row["id"], 1, "DISPATCHING")
    repo.dispatch_transition(first["tenant_id"], first["id"], 2, "UNCERTAIN", 53)
    repo.dispatch_transition(
        completed["tenant_id"], completed["id"], 2, "COMPLETED", 10
    )
    assert client.get(endpoint).status_code == 401
    assert client.get(endpoint, headers=_hdr(env["alpha_reader"])).status_code == 403
    assert client.get(endpoint, headers=admin, params={"limit": 201}).status_code == 422
    result = client.get(endpoint, headers=admin, params={"limit": 1})
    assert result.status_code == 200 and result.headers["cache-control"] == "no-store"
    page = result.json()
    assert len(page["items"]) == 1 and page["next_cursor"]
    next_page = client.get(
        endpoint, headers=admin, params={"after": page["next_cursor"], "limit": 1}
    ).json()
    assert next_page["next_cursor"] is None
    items = page["items"] + next_page["items"]
    assert [i["route_id"] for i in items] == sorted([first["id"], second["id"]])
    assert {i["request_key"]: i["status"] for i in items} == {
        "unconfirmed": "UNCERTAIN",
        "active": "DISPATCHING",
    }
    assert all(i["model"] == first["selected_model"] for i in items)
    assert "sensitive text" not in json.dumps(items)
    assert all("payload_json" not in i and "tenant_id" not in i for i in items)
    assert repo.get_by_id(second["id"])["version"] == 2


def test_deleted_dispatch_cannot_be_charged_again_after_restart(env):
    client = env["client"]
    headers = _hdr(env["alpha_admin"], "paid-request")
    payload = {"query": "private content", "priority": "cost"}
    item = client.post(F01_PREFIX, headers=headers, json=payload).json()["item"]
    state = client.app.state
    repo = state.batch1_f01_repo
    repo.dispatch_transition(item["tenant_id"], item["id"], 1, "DISPATCHING")
    repo.dispatch_transition(item["tenant_id"], item["id"], 2, "COMPLETED", 50)
    url = f"{F01_PREFIX}/{item['id']}"
    assert client.delete(url, headers=headers).status_code == 200
    assert client.get(url, headers=headers).status_code == 404
    state.batch1_f01_repo = router_core.LearnedRouterRepository(state.platform_db_path)
    for path in (F01_PREFIX, F01_PREFIX + "/stream"):
        replay = client.post(path, headers=headers, json=payload)
        assert replay.status_code == 409
        assert replay.json()["detail"]["code"] == "IDEMPOTENCY_CONFLICT"
    assert client.get(F01_PREFIX, headers=headers).json()["count"] == 0
    beta = _hdr(env["beta_admin"], "paid-request")
    assert client.post(F01_PREFIX, headers=beta, json=payload).status_code == 201


def test_retiring_dispatch_key_rolls_back_with_failed_delete(env, monkeypatch):
    client = env["client"]
    headers = _hdr(env["alpha_admin"], "atomic-retirement")
    payload = {"query": "sample", "priority": "cost"}
    item = client.post(F01_PREFIX, headers=headers, json=payload).json()["item"]
    repo = client.app.state.batch1_f01_repo
    tenant, route = item["tenant_id"], item["id"]
    repo.dispatch_transition(tenant, route, 1, "DISPATCHING")
    repo.dispatch_transition(tenant, route, 2, "COMPLETED", 50)
    execute = router_core.Transaction.execute

    def fail_delete(conn, sql, parameters=()):
        if sql.startswith(f"DELETE FROM {router_core.ENTITY_F01} "):
            raise RuntimeError("delete interrupted")
        return execute(conn, sql, parameters)

    with monkeypatch.context() as patch:
        patch.setattr(router_core.Transaction, "execute", fail_delete)
        with pytest.raises(RuntimeError, match="delete interrupted"):
            repo.delete(item_id=route, tenant_id=tenant)
    assert repo.get_by_id(route)["status"] == "COMPLETED"
    with repo._db.transaction() as conn:
        assert conn.execute("SELECT 1 FROM jw_f01_retired_keys").fetchone() is None
    assert repo.delete(item_id=route, tenant_id=tenant)
    with repo._db.transaction() as conn:
        keys = conn.execute("SELECT * FROM jw_f01_retired_keys").fetchall()
    assert [dict(row) for row in keys] == [
        {"tenant_id": tenant, "key_hash": router_core.sha256_hex("atomic-retirement")}
    ]


def test_undispatched_decision_does_not_retire_request_key(env):
    client = env["client"]
    headers = _hdr(env["alpha_admin"], "draft")
    payload = {"query": "draft", "priority": "cost"}
    first = client.post(F01_PREFIX, headers=headers, json=payload).json()["item"]
    url = f"{F01_PREFIX}/{first['id']}"
    assert client.delete(url, headers=headers).status_code == 200
    second = client.post(F01_PREFIX, headers=headers, json=payload)
    assert second.status_code == 201
    assert second.json()["item"]["id"] != first["id"]
