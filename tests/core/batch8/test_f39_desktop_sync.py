"""Positive & negative tests for R38-F39 Standalone Desktop Application."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch8.f39_desktop_sync import (
    EVENT_TYPE_F39,
    reconcile_pending_ops,
)
from openjarvis.core.platform_auth import (
    PlatformAuthGuard,
    SQLiteAuthRepository,
)
from openjarvis.server.batch8_f39_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
)
from openjarvis.server.batch8_f39_routes import router as f39_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch08_f39.db")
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
    app.include_router(f39_router)
    return TestClient(app), key_a, key_b


def test_reconcile_pending_ops_dedup_and_order() -> None:
    ops, last_seq = reconcile_pending_ops(
        current_last_seq=10,
        pending_ops=[
            {"op_id": "op-2", "seq": 15, "entity": "note"},
            {"op_id": "op-1", "seq": 12, "entity": "task"},
            {"op_id": "op-2", "seq": 19, "entity": "note_v2"},
        ],
    )
    assert last_seq == 19
    assert [op["op_id"] for op in ops] == ["op-1", "op-2"]
    assert ops[1]["entity"] == "note_v2"
    assert ops[1]["seq"] == 19


def test_f39_auth_lifecycle_delta_sla_idempotency_lock_tenant_and_sse(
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
        "device_id": "macbook-m4-pro",
        "os_platform": "macos",
        "air_gapped_mode": True,
        "last_seq": 5,
        "pending_ops": [
            {"op_id": "op-2", "seq": 9, "entity": "memory"},
            {"op_id": "op-1", "seq": 7, "entity": "task"},
            {"op_id": "op-2", "seq": 14, "entity": "memory_v2"},
        ],
        "cold_launch_ms": 1120.5,
        "idle_ram_mb": 142.0,
        "status": "synced",
    }
    headers_a = {
        "Authorization": f"Bearer {key_a}",
        "Idempotency-Key": "f39-k1",
    }

    # Invalid OS platform returns 400 with Cache-Control: no-store
    bad_os = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "os_platform": "freebsd"},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f39-bad-os",
        },
    )
    assert bad_os.status_code == 400
    assert bad_os.headers.get("cache-control") == "no-store"

    # Create item (201) -> reconciled last_seq=14, SLA met (<1500ms, <180MB)
    created = client.post(ROUTE_PREFIX, json=base_payload, headers=headers_a)
    assert created.status_code == 201
    body = created.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F39
    item = body["item"]
    item_id = item["id"]
    assert item["last_seq"] == 14
    assert item["os_platform"] == "macos"
    assert item["air_gapped_mode"] is True
    assert item["sla_met"] is True
    assert len(item["pending_ops"]) == 2
    assert item["pending_ops"][0]["op_id"] == "op-1"
    assert item["pending_ops"][1]["entity"] == "memory_v2"

    # Idempotent replay on alias prefix returns 200
    replay = client.post(ALIAS_PREFIX, json=base_payload, headers=headers_a)
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item_id

    # Idempotency conflict with different payload returns 409
    conflict = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "idle_ram_mb": 160.0},
        headers=headers_a,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"

    # Launch >= 1500ms or RAM >= 180MB fails SLA
    slow_launch = client.post(
        f"{ALIAS_PREFIX}/execute",
        json={**base_payload, "os_platform": "windows", "cold_launch_ms": 1500.0},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f39-sla-launch",
        },
    )
    assert slow_launch.status_code == 201
    assert slow_launch.json()["item"]["sla_met"] is False

    high_ram = client.post(
        f"{ALIAS_PREFIX}/execute",
        json={**base_payload, "os_platform": "linux", "idle_ram_mb": 180.0},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f39-sla-ram",
        },
    )
    assert high_ram.status_code == 201
    assert high_ram.json()["item"]["sla_met"] is False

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
        json={"expected_version": 9, "status": "archived"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert bad_ver.status_code == 409
    assert bad_ver.headers.get("cache-control") == "no-store"

    # Regressing last_seq on update returns 400
    regress = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={"expected_version": 1, "last_seq": 5},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert regress.status_code == 400
    assert regress.headers.get("cache-control") == "no-store"

    # Valid optimistic lock update advances seq and increments version
    good_ver = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        json={
            "expected_version": 1,
            "os_platform": "linux",
            "last_seq": 22,
            "cold_launch_ms": 980.0,
            "idle_ram_mb": 120.0,
            "status": "archived",
        },
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert good_ver.status_code == 200
    updated_item = good_ver.json()["item"]
    assert updated_item["version"] == 2
    assert updated_item["os_platform"] == "linux"
    assert updated_item["last_seq"] == 22
    assert updated_item["sla_met"] is True
    assert updated_item["status"] == "archived"

    # SSE stream emits started and completed events
    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json=base_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f39-sse",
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
