"""Positive & negative integration tests for R38-F34 Offline-First PWA."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch7.f34_offline_pwa import (
    EVENT_TYPE_F34,
    reconcile_mutations_and_cursor,
)
from openjarvis.core.platform_auth import (
    PlatformAuthGuard,
    SQLiteAuthRepository,
)
from openjarvis.server.batch7_f34_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
)
from openjarvis.server.batch7_f34_routes import router as f34_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch07_f34.db")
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
    app.include_router(f34_router)
    return TestClient(app), key_a, key_b


def test_reconcile_mutations_dedup_and_order() -> None:
    muts, cursor = reconcile_mutations_and_cursor(
        initial_cursor=10,
        pending_mutations=[
            {"mutation_id": "m2", "op": "upsert", "seq": 15},
            {"mutation_id": "m1", "op": "create", "seq": 12},
            {"mutation_id": "m2", "op": "upsert_v2", "seq": 18},
        ],
    )
    assert cursor == 18
    assert [m["mutation_id"] for m in muts] == ["m1", "m2"]
    assert muts[1]["op"] == "upsert_v2"
    assert muts[1]["seq"] == 18


def test_f34_auth_lifecycle_cursor_sla_idempotency_lock_tenant_and_sse(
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

    raw_endpoint = "https://fcm.googleapis.com/fcm/send/device-token-abc123"
    expected_sha256 = hashlib.sha256(raw_endpoint.encode("utf-8")).hexdigest()
    base_payload = {
        "device_id": "pixel-9-pro",
        "storage_backend": "indexeddb",
        "initial_cursor": 5,
        "pending_mutations": [
            {"mutation_id": "mut-2", "op": "update", "seq": 9},
            {"mutation_id": "mut-1", "op": "insert", "seq": 7},
            {"mutation_id": "mut-2", "op": "update_final", "seq": 12},
        ],
        "push_endpoint": raw_endpoint,
        "lighthouse_pwa_score": 97,
    }
    headers_a = {
        "Authorization": f"Bearer {key_a}",
        "Idempotency-Key": "f34-k1",
    }

    # Non-HTTPS push endpoint returns 400 with Cache-Control: no-store
    bad_push = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "push_endpoint": "http://insecure.example/push"},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f34-bad-push",
        },
    )
    assert bad_push.status_code == 400
    assert bad_push.headers.get("cache-control") == "no-store"

    # Create item (201) -> cursor advances to 12, SHA-256 stored, SLA met
    created = client.post(ROUTE_PREFIX, json=base_payload, headers=headers_a)
    assert created.status_code == 201
    body = created.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F34
    item = body["item"]
    item_id = item["id"]
    assert item["sync_cursor"] == 12
    assert item["storage_backend"] == "indexeddb"
    assert item["push_endpoint_sha256"] == expected_sha256
    assert "push_endpoint" not in item["payload"]
    assert item["sla_met"] is True
    assert len(item["pending_mutations"]) == 2

    # Idempotent replay on alias prefix returns 200
    replay = client.post(ALIAS_PREFIX, json=base_payload, headers=headers_a)
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item_id

    # Idempotency conflict with different payload returns 409
    conflict = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "lighthouse_pwa_score": 90},
        headers=headers_a,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"

    # OPFS backend with Lighthouse PWA < 95 fails SLA
    below_sla = client.post(
        f"{ALIAS_PREFIX}/execute",
        json={
            **base_payload,
            "storage_backend": "opfs",
            "lighthouse_pwa_score": 94,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f34-sla-miss",
        },
    )
    assert below_sla.status_code == 201
    assert below_sla.json()["item"]["storage_backend"] == "opfs"
    assert below_sla.json()["item"]["sla_met"] is False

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

    # Regressing sync cursor on update returns 400
    regress = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={"expected_version": 1, "sync_cursor": 5},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert regress.status_code == 400
    assert regress.headers.get("cache-control") == "no-store"

    # Valid optimistic lock update advances cursor and increments version
    good_ver = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        json={
            "expected_version": 1,
            "storage_backend": "opfs",
            "sync_cursor": 20,
            "lighthouse_pwa_score": 95,
            "status": "archived",
        },
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert good_ver.status_code == 200
    updated_item = good_ver.json()["item"]
    assert updated_item["version"] == 2
    assert updated_item["storage_backend"] == "opfs"
    assert updated_item["sync_cursor"] == 20
    assert updated_item["sla_met"] is True
    assert updated_item["status"] == "archived"

    # SSE stream emits started and completed events
    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json=base_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f34-sse",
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
