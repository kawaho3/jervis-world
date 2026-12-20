"""Integration tests for R38-F36 Active-Active Multi-Region Geo-Replication."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch8.f36_geo_replication import EVENT_TYPE_F36
from openjarvis.core.platform_auth import (
    PlatformAuthGuard,
    SQLiteAuthRepository,
)
from openjarvis.server.batch8_f36_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
)
from openjarvis.server.batch8_f36_routes import router as f36_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch08_f36.db")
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
    app.include_router(f36_router)
    return TestClient(app), key_a, key_b


def test_f36_auth_topology_sla_idempotency_lock_tenant_sse_and_delete(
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
        "home_region": "us-east-1",
        "replica_regions": ["eu-central-1", "ap-south-1"],
        "routing_policy": "latency_based",
        "edge_ttfb_ms": 42.5,
        "metadata": {"tier": "active-active"},
    }
    headers_a = {
        "Authorization": f"Bearer {key_a}",
        "Idempotency-Key": "f36-k1",
    }

    # Unknown region returns 400 with Cache-Control: no-store
    bad_region = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "home_region": "mars-west-1"},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f36-bad-region",
        },
    )
    assert bad_region.status_code == 400
    assert bad_region.headers.get("cache-control") == "no-store"

    # home_region duplicated in replica_regions returns 400
    dup_home = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "replica_regions": ["us-east-1", "eu-west-1"]},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f36-dup-home",
        },
    )
    assert dup_home.status_code == 400
    assert dup_home.headers.get("cache-control") == "no-store"

    # Create valid multi-region shard (201) -> < 80ms TTFB SLA met
    created = client.post(ROUTE_PREFIX, json=base_payload, headers=headers_a)
    assert created.status_code == 201
    body = created.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F36
    item = body["item"]
    item_id = item["id"]
    assert item["home_region"] == "us-east-1"
    assert item["replica_regions"] == ["eu-central-1", "ap-south-1"]
    assert item["routing_policy"] == "latency_based"
    assert item["edge_ttfb_ms"] == 42.5
    assert item["sla_met"] is True

    # Idempotent replay on alias prefix returns 200
    replay = client.post(ALIAS_PREFIX, json=base_payload, headers=headers_a)
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item_id

    # Idempotency conflict with different payload returns 409
    conflict = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "edge_ttfb_ms": 95.0},
        headers=headers_a,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"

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
        json={"expected_version": 9, "status": "draining"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert bad_ver.status_code == 409
    assert bad_ver.headers.get("cache-control") == "no-store"

    # Valid optimistic lock update changes routing policy and TTFB SLA status
    good_ver = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        json={
            "expected_version": 1,
            "routing_policy": "failover_only",
            "edge_ttfb_ms": 88.0,
            "status": "failover",
        },
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert good_ver.status_code == 200
    updated_item = good_ver.json()["item"]
    assert updated_item["version"] == 2
    assert updated_item["routing_policy"] == "failover_only"
    assert updated_item["edge_ttfb_ms"] == 88.0
    assert updated_item["sla_met"] is False
    assert updated_item["status"] == "failover"

    # SSE stream emits started and completed events
    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json=base_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f36-sse",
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
