"""Integration tests for R38-F43 Multi-LoRA Hot-Swap Adapter Plane."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch9.f43_multi_lora_plane import (
    EVENT_TYPE_F43,
    evaluate_swap_sla,
)
from openjarvis.core.platform_auth import (
    PlatformAuthGuard,
    SQLiteAuthRepository,
)
from openjarvis.server.batch9_f43_routes import ALIAS_PREFIX, ROUTE_PREFIX
from openjarvis.server.batch9_f43_routes import router as f43_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"
VALID_DIGEST = hashlib.sha256(b"kestrel-lora-weights-v1").hexdigest()


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch09_f43.db")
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
    app.include_router(f43_router)
    return TestClient(app), key_a, key_b


def test_evaluate_swap_sla_boundary() -> None:
    assert evaluate_swap_sla(14.99) is True
    assert evaluate_swap_sla(15.0) is False
    assert evaluate_swap_sla(22.5) is False


def test_f43_auth_validation_sla_idempotency_lock_tenant_sse_and_delete(
    tmp_path: Path,
) -> None:
    client, key_a, key_b = _make_app(tmp_path)

    # Unauthenticated request returns 401 with Cache-Control: no-store
    unauth = client.get(ROUTE_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    # Health check works on both primary and alias prefixes
    assert client.get(f"{ROUTE_PREFIX}/health").status_code == 200
    assert client.get(f"{ALIAS_PREFIX}/health").status_code == 200

    base_payload = {
        "base_model": "llama-3.1-8b-instruct",
        "adapter_name": "sql-specialist-v1",
        "lora_rank": 16,
        "weights_sha256": VALID_DIGEST,
        "lru_pinned": True,
        "swap_latency_ms": 8.4,
        "metadata": {"quant": "bf16"},
    }
    headers_a = {
        "Authorization": f"Bearer {key_a}",
        "Idempotency-Key": "f43-k1",
    }

    # Invalid lora_rank returns 400 with Cache-Control: no-store
    bad_rank = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "lora_rank": 24},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f43-bad-rank",
        },
    )
    assert bad_rank.status_code == 400
    assert bad_rank.headers.get("cache-control") == "no-store"

    # Malformed weights_sha256 (short / uppercase) returns 400
    bad_sha = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "weights_sha256": VALID_DIGEST.upper()},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f43-bad-sha",
        },
    )
    assert bad_sha.status_code == 400
    assert bad_sha.headers.get("cache-control") == "no-store"

    short_sha = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "weights_sha256": "deadbeef"},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f43-short-sha",
        },
    )
    assert short_sha.status_code == 400
    assert short_sha.headers.get("cache-control") == "no-store"

    # Valid LoRA adapter registration (201) -> < 15ms swap SLA met
    created = client.post(ROUTE_PREFIX, json=base_payload, headers=headers_a)
    assert created.status_code == 201
    body = created.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F43
    item = body["item"]
    item_id = item["id"]
    assert item["lora_rank"] == 16
    assert item["weights_sha256"] == VALID_DIGEST
    assert item["lru_pinned"] is True
    assert item["swap_latency_ms"] == 8.4
    assert item["sla_met"] is True
    assert item["status"] == "active"

    # Idempotent replay on alias prefix returns 200
    replay = client.post(ALIAS_PREFIX, json=base_payload, headers=headers_a)
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item_id

    # Idempotency conflict with different payload returns 409
    conflict = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "lora_rank": 32},
        headers=headers_a,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"

    # Swap latency >= 15.0ms marks sla_met as False
    slow = client.post(
        f"{ALIAS_PREFIX}/execute",
        json={**base_payload, "swap_latency_ms": 17.5},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f43-slow",
        },
    )
    assert slow.status_code == 201
    assert slow.json()["item"]["sla_met"] is False

    # Cross-tenant read denied with 403
    x_tenant = client.get(
        f"{ROUTE_PREFIX}/{item_id}",
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert x_tenant.status_code == 403
    assert x_tenant.headers.get("cache-control") == "no-store"

    # Optimistic lock conflict returns 409
    bad_ver = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={"expected_version": 9, "lru_pinned": False},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert bad_ver.status_code == 409
    assert bad_ver.headers.get("cache-control") == "no-store"

    # Valid optimistic lock update increments version
    good_ver = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        json={
            "expected_version": 1,
            "lru_pinned": False,
            "swap_latency_ms": 16.2,
            "status": "warm",
        },
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert good_ver.status_code == 200
    updated_item = good_ver.json()["item"]
    assert updated_item["version"] == 2
    assert updated_item["lru_pinned"] is False
    assert updated_item["swap_latency_ms"] == 16.2
    assert updated_item["sla_met"] is False
    assert updated_item["status"] == "warm"

    # SSE stream emits started and completed events
    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json=base_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f43-sse",
        },
    )
    assert sse.status_code == 200
    assert "event: started" in sse.text
    assert "event: completed" in sse.text

    # Delete + 404 verification
    deleted = client.delete(
        f"{ROUTE_PREFIX}/{item_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True

    missing = client.get(
        f"{ROUTE_PREFIX}/{item_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert missing.status_code == 404
    assert missing.headers.get("cache-control") == "no-store"
