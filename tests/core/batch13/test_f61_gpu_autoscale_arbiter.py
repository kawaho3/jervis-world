"""Comprehensive pytest suite for Batch 13 (R38-F61 GPU Autoscale Arbiter)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch13_f61_routes import ALIAS_PREFIX, ROUTE_PREFIX, router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch13_f61.db")
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(auth_repo, signing_secret=TEST_SIGNING_SECRET)
    key_a = auth_repo.create_api_key(
        tenant_id="tenant-alpha", actor_id="actor-a", roles=["admin"]
    )
    key_b = auth_repo.create_api_key(
        tenant_id="tenant-beta", actor_id="actor-b", roles=["admin"]
    )
    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.include_router(router)
    return TestClient(app), key_a, key_b


def test_f61_health_and_auth_enforcement(tmp_path: Path) -> None:
    client, _key_a, _key_b = _make_app(tmp_path)

    health = client.get(f"{ROUTE_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F61"

    unauth = client.get(ROUTE_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    spoofed = client.get(
        ROUTE_PREFIX,
        headers={"x-tenant-id": "tenant-alpha", "x-actor-id": "actor-a"},
    )
    assert spoofed.status_code == 401
    assert spoofed.headers.get("cache-control") == "no-store"

    alias_unauth = client.get(ALIAS_PREFIX)
    assert alias_unauth.status_code == 401
    assert alias_unauth.headers.get("cache-control") == "no-store"


def test_f61_spot_autoscale_and_validation(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)

    unencrypted = client.post(
        ROUTE_PREFIX,
        json={
            "gpu_sku": "H100-80GB",
            "runtime_engine": "sglang",
            "queue_depth": 16,
            "spot_price_usd_hr": 1.2,
            "on_demand_price_usd_hr": 4.0,
            "cold_start_seconds": 28.0,
            "weights_encrypted": False,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f61-unenc-1",
        },
    )
    assert unencrypted.status_code == 400
    assert unencrypted.headers.get("cache-control") == "no-store"
    assert "Encrypted model weights required" in unencrypted.json()["detail"]["message"]

    bad_runtime = client.post(
        ROUTE_PREFIX,
        json={
            "gpu_sku": "H100-80GB",
            "runtime_engine": "tensorrt",
            "queue_depth": 16,
            "spot_price_usd_hr": 1.2,
            "on_demand_price_usd_hr": 4.0,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f61-bad-rt-1",
        },
    )
    assert bad_runtime.status_code == 400

    resp = client.post(
        ROUTE_PREFIX,
        json={
            "gpu_sku": "H100-80GB",
            "runtime_engine": "sglang",
            "queue_depth": 25,
            "spot_price_usd_hr": 1.2,
            "on_demand_price_usd_hr": 4.0,
            "cold_start_seconds": 28.0,
            "weights_encrypted": True,
            "spot_preempted": False,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f61-spot-ok",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["created"] is True
    item = body["item"]
    assert item["gpu_sku"] == "H100-80GB"
    assert item["runtime_engine"] == "sglang"
    assert item["target_replicas"] == 4
    assert item["savings_pct"] == 70.0
    assert item["savings_pct"] >= 60.0
    assert item["cold_start_sla_met"] is True
    assert item["weights_encrypted"] is True
    assert item["spot_preempted"] is False
    assert item["overflow_target"] == "spot-pool"
    assert item["status"] == "scaled_spot"
    assert item["version"] == 1
    assert len(item["payload_hash"]) == 64
    assert len(item["audit_checksum"]) == 64
    assert body["event"]["specversion"] == "1.0"


def test_f61_spot_preemption_and_idempotency(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)
    payload = {
        "gpu_sku": "A100-80GB",
        "runtime_engine": "vllm",
        "queue_depth": 0,
        "spot_price_usd_hr": 1.0,
        "on_demand_price_usd_hr": 3.2,
        "cold_start_seconds": 40.0,
        "weights_encrypted": True,
        "spot_preempted": True,
    }
    first = client.post(
        f"{ROUTE_PREFIX}/execute",
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f61-preempt-1",
        },
    )
    assert first.status_code == 201
    item = first.json()["item"]
    assert item["target_replicas"] == 1
    assert item["spot_preempted"] is True
    assert item["overflow_target"] == "cloud-on-demand"
    assert item["status"] == "cloud_overflow"

    replay = client.post(
        ROUTE_PREFIX,
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f61-preempt-1",
        },
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item["id"]

    conflict_payload = dict(payload, queue_depth=32)
    conflict = client.post(
        ROUTE_PREFIX,
        json=conflict_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f61-preempt-1",
        },
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"


def test_f61_isolation_locking_stream_and_delete(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    created = client.post(
        ROUTE_PREFIX,
        json={
            "gpu_sku": "H100-80GB",
            "runtime_engine": "sglang",
            "queue_depth": 16,
            "spot_price_usd_hr": 1.1,
            "on_demand_price_usd_hr": 3.5,
            "cold_start_seconds": 25.0,
            "weights_encrypted": True,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f61-life-1",
        },
    )
    assert created.status_code == 201
    record_id = created.json()["item"]["id"]

    cross_get = client.get(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert cross_get.status_code == 404
    assert cross_get.headers.get("cache-control") == "no-store"

    cross_patch = client.patch(
        f"{ROUTE_PREFIX}/{record_id}",
        json={"expected_version": 1, "status": "archived"},
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert cross_patch.status_code == 404

    cross_delete = client.delete(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert cross_delete.status_code == 404

    list_b = client.get(
        f"{ROUTE_PREFIX}/items",
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert list_b.status_code == 200
    assert list_b.json()["count"] == 0

    stale = client.patch(
        f"{ROUTE_PREFIX}/{record_id}",
        json={"expected_version": 9, "status": "archived"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert stale.status_code == 409
    assert stale.headers.get("cache-control") == "no-store"

    updated = client.patch(
        f"{ROUTE_PREFIX}/{record_id}",
        json={"expected_version": 1, "status": "archived"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert updated.status_code == 200
    assert updated.json()["item"]["version"] == 2
    assert updated.json()["item"]["status"] == "archived"

    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json={
            "gpu_sku": "L40S-48GB",
            "runtime_engine": "vllm",
            "queue_depth": 8,
            "spot_price_usd_hr": 0.45,
            "on_demand_price_usd_hr": 1.2,
            "cold_start_seconds": 30.0,
            "weights_encrypted": True,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f61-sse-1",
        },
    )
    assert sse.status_code == 200
    assert "event: started" in sse.text
    assert "event: completed" in sse.text

    deleted = client.delete(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "id": record_id}

    after_get = client.get(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert after_get.status_code == 404

    after_delete = client.delete(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert after_delete.status_code == 404
