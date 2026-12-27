"""Comprehensive pytest suite for Batch 15 (R38-F72 Desktop Local AI Hub)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch15_f72_routes import ALIAS_PREFIX, ROUTE_PREFIX, router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch15_f72.db")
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


def test_f72_health_and_auth_enforcement(tmp_path: Path) -> None:
    client, _key_a, _key_b = _make_app(tmp_path)

    health = client.get(f"{ROUTE_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F72"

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


def test_f72_offline_policy_and_healthy_local_start(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)

    violated = client.post(
        ROUTE_PREFIX,
        json={
            "runtime_engine": "ollama",
            "model_gguf": "qwen2.5-3b-q4_k_m.gguf",
            "available_ram_gb": 16.0,
            "required_ram_gb": 6.0,
            "model_start_seconds": 4.2,
            "mcp_firewall_enabled": True,
            "allow_cloud_sync": True,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f72-cloud-bad-1",
        },
    )
    assert violated.status_code == 400
    assert violated.headers.get("cache-control") == "no-store"
    assert (
        "100% offline localhost policy violated" in violated.json()["detail"]["message"]
    )

    bad_engine = client.post(
        ROUTE_PREFIX,
        json={"runtime_engine": "cloud-openai"},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f72-engine-bad-1",
        },
    )
    assert bad_engine.status_code == 400
    assert bad_engine.headers.get("cache-control") == "no-store"

    resp = client.post(
        ROUTE_PREFIX,
        json={
            "runtime_engine": "llamacpp",
            "model_gguf": "qwen2.5-3b-q4_k_m.gguf",
            "available_ram_gb": 16.0,
            "required_ram_gb": 6.0,
            "model_start_seconds": 4.2,
            "mcp_firewall_enabled": True,
            "allow_cloud_sync": False,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f72-local-ok-1",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["created"] is True
    item = body["item"]
    assert item["runtime_engine"] == "llamacpp"
    assert item["model_gguf"] == "qwen2.5-3b-q4_k_m.gguf"
    assert item["model_start_seconds"] < 10.0
    assert item["start_sla_met"] is True
    assert item["quantization_advised"] is False
    assert item["recommended_quant"] == "Q4_K_M"
    assert item["mcp_firewall_enabled"] is True
    assert item["offline_localhost_only"] is True
    assert item["status"] == "running_local"
    assert item["version"] == 1
    assert len(item["payload_hash"]) == 64
    assert len(item["audit_checksum"]) == 64
    assert body["event"]["specversion"] == "1.0"


def test_f72_ram_oom_quantization_advisor_and_idempotency(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)
    payload = {
        "runtime_engine": "mlx",
        "model_gguf": "qwen2.5-32b-q4_k_m.gguf",
        "available_ram_gb": 8.0,
        "required_ram_gb": 24.0,
        "model_start_seconds": 8.5,
        "mcp_firewall_enabled": True,
        "allow_cloud_sync": False,
    }
    first = client.post(
        f"{ROUTE_PREFIX}/execute",
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f72-oom-1",
        },
    )
    assert first.status_code == 201
    item = first.json()["item"]
    assert item["quantization_advised"] is True
    assert item["recommended_quant"] == "Q4_K_M"
    assert item["status"] == "quantization_advised"

    low_ram = client.post(
        ROUTE_PREFIX,
        json=dict(payload, available_ram_gb=4.0),
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f72-oom-low-1",
        },
    )
    assert low_ram.status_code == 201
    assert low_ram.json()["item"]["quantization_advised"] is True
    assert low_ram.json()["item"]["recommended_quant"] == "Q3_K_S"
    assert low_ram.json()["item"]["status"] == "quantization_advised"

    replay = client.post(
        ROUTE_PREFIX,
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f72-oom-1",
        },
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item["id"]

    conflict_payload = dict(payload, model_start_seconds=12.0)
    conflict = client.post(
        ROUTE_PREFIX,
        json=conflict_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f72-oom-1",
        },
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"


def test_f72_isolation_locking_stream_and_delete(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    created = client.post(
        ROUTE_PREFIX,
        json={
            "runtime_engine": "ollama",
            "model_gguf": "qwen2.5-3b-q4_k_m.gguf",
            "available_ram_gb": 16.0,
            "required_ram_gb": 6.0,
            "model_start_seconds": 3.1,
            "mcp_firewall_enabled": True,
            "allow_cloud_sync": False,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f72-life-1",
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
            "runtime_engine": "ollama",
            "model_gguf": "qwen2.5-3b-q4_k_m.gguf",
            "available_ram_gb": 16.0,
            "required_ram_gb": 6.0,
            "model_start_seconds": 4.0,
            "mcp_firewall_enabled": True,
            "allow_cloud_sync": False,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f72-sse-1",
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
