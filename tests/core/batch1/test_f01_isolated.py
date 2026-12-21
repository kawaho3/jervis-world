"""Isolated regression tests for R38-F01 (Batch 01)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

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
