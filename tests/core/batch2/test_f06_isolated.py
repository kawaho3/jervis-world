"""Isolated regression tests for R38-F06 (Batch 02)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch2_f06_routes import (
    ROUTE_PREFIX as F06_PREFIX,
)
from openjarvis.server.batch2_f06_routes import (
    router as f06_router,
)


def _hdr(api_key: str, idem: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {api_key}"}
    if idem is not None:
        h["Idempotency-Key"] = idem
    return h


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, Any]:
    db_path = tmp_path / "batch2.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(
        auth_repo,
        signing_secret="test-signing-secret-0123456789abcdef0123456789abcdef",
    )
    alpha_admin = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice",
        roles=["admin"],
    )
    beta_writer = auth_repo.create_api_key(
        tenant_id="tenant-beta",
        actor_id="bob",
        roles=["writer"],
    )

    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.include_router(f06_router)
    return {
        "client": TestClient(app),
        "alpha_admin": alpha_admin,
        "beta_writer": beta_writer,
    }


def test_f06_local_first_cloud_burst_idempotency_and_isolation(
    env: dict[str, Any],
) -> None:
    client: TestClient = env["client"]
    alpha: str = env["alpha_admin"]
    beta: str = env["beta_writer"]

    # Unauthenticated rejected (401 + no-store)
    r_unauth = client.get(F06_PREFIX)
    assert r_unauth.status_code == 401
    assert r_unauth.headers.get("cache-control") == "no-store"

    # High queue depth bursts to cloud
    r_burst = client.post(
        F06_PREFIX,
        headers=_hdr(alpha, "k-f06-burst"),
        json={
            "workload_type": "chat",
            "queue_depth": 40,
            "max_queue_threshold": 10,
            "allow_cloud_burst": True,
            "estimated_tokens": 2000,
        },
    )
    assert r_burst.status_code == 201
    item = r_burst.json()["item"]
    assert item["target_tier"] == "cloud-burst"
    assert item["estimated_cost_usd"] > 0

    # Idempotent replay (200) and conflict (409)
    r_rep = client.post(
        F06_PREFIX,
        headers=_hdr(alpha, "k-f06-burst"),
        json={
            "workload_type": "chat",
            "queue_depth": 40,
            "max_queue_threshold": 10,
            "allow_cloud_burst": True,
            "estimated_tokens": 2000,
        },
    )
    assert r_rep.status_code == 200
    r_conf = client.post(
        F06_PREFIX,
        headers=_hdr(alpha, "k-f06-burst"),
        json={"workload_type": "embedding", "queue_depth": 1},
    )
    assert r_conf.status_code == 409

    # Optimistic lock conflict & valid update
    item_id = item["id"]
    assert (
        client.put(
            f"{F06_PREFIX}/{item_id}",
            headers=_hdr(alpha),
            json={"expected_version": 9, "status": "COMPLETED"},
        ).status_code
        == 409
    )
    assert (
        client.put(
            f"{F06_PREFIX}/{item_id}",
            headers=_hdr(alpha),
            json={"expected_version": 1, "status": "COMPLETED"},
        ).status_code
        == 200
    )

    # Cross-tenant isolation (403) + delete (200 -> 404)
    assert client.get(f"{F06_PREFIX}/{item_id}", headers=_hdr(beta)).status_code == 403
    assert (
        client.delete(f"{F06_PREFIX}/{item_id}", headers=_hdr(alpha)).status_code == 200
    )
    assert client.get(f"{F06_PREFIX}/{item_id}", headers=_hdr(alpha)).status_code == 404


def _stream_record(response):
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    started, completed = response.text.strip().split("\n\n")
    assert started.startswith("event: started\n")
    assert completed.startswith("event: completed\ndata: ")
    return json.loads(completed.split("\ndata: ", 1)[1])


def test_f06_stream_independent_and_explicit_replay_no_cross_tenant(env):
    client = env["client"]
    actor = env["alpha_admin"]
    url = f"{F06_PREFIX}/stream"
    payload = {"workload_type": "embedding", "allow_cloud_burst": False}
    first = _stream_record(client.post(url, headers=_hdr(actor), json=payload))
    second = _stream_record(client.post(url, headers=_hdr(actor), json={}))
    assert first["id"] != second["id"]
    headers = _hdr(actor, "same-stream")
    original = _stream_record(client.post(url, headers=headers, json=payload))
    assert _stream_record(client.post(url, headers=headers, json=payload)) == original
    collision = client.post(url, headers=headers, json={})
    assert collision.status_code == 409
    assert collision.json()["detail"]["code"] == "IDEMPOTENCY_CONFLICT"
    other = _stream_record(
        client.post(url, headers=_hdr(env["beta_writer"], "same-stream"), json=payload)
    )
    assert other["id"] != original["id"]


def test_f06_switch_to_degraded_updates_endpoint_and_cost_together(env):
    client = env["client"]
    headers = _hdr(env["alpha_admin"], "fallback")
    created = client.post(
        F06_PREFIX,
        headers=headers,
        json={"workload_type": "embedding", "queue_depth": 42},
    )
    item = created.json()["item"]
    assert item["target_tier"] == "cloud-burst"
    assert item["estimated_cost_usd"] > 0
    path = f"{F06_PREFIX}/{item['id']}"
    updated = client.put(
        path, headers=headers, json={"expected_version": 1, "status": "DEGRADED"}
    )
    assert updated.status_code == 200
    record = updated.json()["item"]
    assert record["version"] == 2
    assert record["target_tier"] == "local-ollama"
    assert record["provider_endpoint"].endswith("/nomic-embed-text")
    assert record["estimated_cost_usd"] == 0
    assert record["degraded_fallback_used"] == 1
    assert record["audit_checksum"] != item["audit_checksum"]
    assert client.get(path, headers=headers).json()["item"] == record


def test_f06_cannot_switch_to_cloud_if_original_policy_disallows_it(env):
    client = env["client"]
    headers = _hdr(env["alpha_admin"], "no-cloud")
    created = client.post(
        F06_PREFIX, headers=headers, json={"allow_cloud_burst": False}
    )
    item = created.json()["item"]
    path = f"{F06_PREFIX}/{item['id']}"
    result = client.put(
        path, headers=headers, json={"expected_version": 1, "status": "CLOUD_BURST"}
    )
    assert result.status_code == 400
    assert result.json()["detail"]["code"] == "VALIDATION_ERROR"
    assert client.get(path, headers=headers).json()["item"] == item


def test_f06_degraded_embedding_uses_embedding_model_and_honors_opt_out(env):
    client = env["client"]
    actor = env["alpha_admin"]
    client.get(f"{F06_PREFIX}/health")
    client.app.state.batch2_f06_repo.set_tenant_degraded("tenant-alpha", True)
    opts = {"workload_type": "embedding", "queue_depth": 50}
    success = client.post(F06_PREFIX, headers=_hdr(actor, "degraded"), json=opts)
    assert success.status_code == 201
    item = success.json()["item"]
    assert item["status"] == "DEGRADED"
    assert item["target_tier"] == "local-ollama"
    assert item["provider_endpoint"].endswith("/nomic-embed-text")
    assert item["estimated_cost_usd"] == 0
    refused = client.post(
        f"{F06_PREFIX}/stream",
        headers=_hdr(actor, "no-fallback"),
        json={**opts, "allow_offline_fallback": False},
    )
    assert refused.status_code == 400
    assert refused.json()["detail"]["code"] == "VALIDATION_ERROR"
