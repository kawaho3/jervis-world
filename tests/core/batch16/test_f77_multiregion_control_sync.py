"""Regression tests for Batch 16 R38-F77 (Multi-Region Active-Active Control Sync)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch16_f77_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
)
from openjarvis.server.batch16_f77_routes import (
    router as f77_router,
)

_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_client(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch16_f77.sqlite")
    auth_repo = SQLiteAuthRepository(db_path)
    key_a = auth_repo.create_api_key(
        tenant_id="tenant_a", actor_id="actor_a", roles=["admin"]
    )
    key_b = auth_repo.create_api_key(
        tenant_id="tenant_b", actor_id="actor_b", roles=["admin"]
    )
    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = PlatformAuthGuard(auth_repo, signing_secret=_SECRET)
    app.include_router(f77_router)
    return TestClient(app), key_a, key_b


def test_f77_health_and_unauthenticated_401(tmp_path: Path) -> None:
    client, _, _ = _make_client(tmp_path)
    for prefix in (ROUTE_PREFIX, ALIAS_PREFIX):
        health = client.get(f"{prefix}/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.json()["feature"] == "R38-F77"

        unauth = client.get(prefix)
        assert unauth.status_code == 401
        assert unauth.headers.get("cache-control") == "no-store"


def test_f77_gdpr_eu_pin_enforcement(tmp_path: Path) -> None:
    client, key_a, _ = _make_client(tmp_path)
    headers_a = {"Authorization": f"Bearer {key_a}"}

    bad_replica = client.post(
        ROUTE_PREFIX,
        json={
            "primary_region": "eu-central-1",
            "replica_regions": ["eu-west-1", "us-east-1"],
            "gdpr_eu_pinned": True,
            "local_pop_hop_ms": 8.2,
        },
        headers={**headers_a, "Idempotency-Key": "f77-bad-replica"},
    )
    assert bad_replica.status_code == 400
    assert bad_replica.headers.get("cache-control") == "no-store"

    bad_primary = client.post(
        ROUTE_PREFIX,
        json={
            "primary_region": "us-west-2",
            "replica_regions": ["eu-west-1"],
            "gdpr_eu_pinned": True,
            "local_pop_hop_ms": 8.2,
        },
        headers={**headers_a, "Idempotency-Key": "f77-bad-primary"},
    )
    assert bad_primary.status_code == 400

    # Non-EU allowed when gdpr_eu_pinned=False
    unpinned = client.post(
        ROUTE_PREFIX,
        json={
            "primary_region": "us-west-2",
            "replica_regions": ["ap-south-1"],
            "gdpr_eu_pinned": False,
            "local_pop_hop_ms": 11.0,
        },
        headers={**headers_a, "Idempotency-Key": "f77-unpinned"},
    )
    assert unpinned.status_code == 201
    assert unpinned.json()["item"]["status"] == "synced"


def test_f77_pop_hop_sla_and_degraded_status(tmp_path: Path) -> None:
    client, key_a, _ = _make_client(tmp_path)
    headers_a = {"Authorization": f"Bearer {key_a}"}

    fast = client.post(
        ROUTE_PREFIX,
        json={
            "primary_region": "eu-central-1",
            "replica_regions": ["eu-west-1"],
            "gdpr_eu_pinned": True,
            "local_pop_hop_ms": 12.4,
        },
        headers={**headers_a, "Idempotency-Key": "f77-fast"},
    )
    assert fast.status_code == 201
    fast_item = fast.json()["item"]
    assert fast_item["pop_sla_met"] is True
    assert fast_item["status"] == "synced"

    slow = client.post(
        ROUTE_PREFIX,
        json={
            "primary_region": "eu-central-1",
            "replica_regions": ["eu-west-1"],
            "gdpr_eu_pinned": True,
            "local_pop_hop_ms": 15.0,
        },
        headers={**headers_a, "Idempotency-Key": "f77-slow"},
    )
    assert slow.status_code == 201
    slow_item = slow.json()["item"]
    assert slow_item["pop_sla_met"] is False
    assert slow_item["status"] == "degraded"


def test_f77_split_brain_crdt_digest_determinism(tmp_path: Path) -> None:
    client, key_a, _ = _make_client(tmp_path)
    headers_a = {"Authorization": f"Bearer {key_a}"}

    r1 = client.post(
        ROUTE_PREFIX,
        json={
            "primary_region": "eu-central-1",
            "replica_regions": ["eu-west-3", "eu-west-1"],
            "gdpr_eu_pinned": True,
            "local_pop_hop_ms": 9.5,
            "split_brain_detected": True,
            "crdt_key_updates": {"b": "v2", "a": "v1"},
        },
        headers={**headers_a, "Idempotency-Key": "f77-crdt-1"},
    )
    r2 = client.post(
        ROUTE_PREFIX,
        json={
            "primary_region": "eu-central-1",
            "replica_regions": ["eu-west-1", "eu-west-3"],
            "gdpr_eu_pinned": True,
            "local_pop_hop_ms": 9.5,
            "split_brain_detected": True,
            "crdt_key_updates": {"a": "v1", "b": "v2"},
        },
        headers={**headers_a, "Idempotency-Key": "f77-crdt-2"},
    )
    assert r1.status_code == 201
    assert r2.status_code == 201
    item1 = r1.json()["item"]
    item2 = r2.json()["item"]
    assert item1["status"] == "crdt_reconciled"
    assert item2["status"] == "crdt_reconciled"
    assert len(item1["crdt_merged_state_digest"]) == 64
    assert item1["crdt_merged_state_digest"] == item2["crdt_merged_state_digest"]


def test_f77_idempotency_isolation_locking_delete_and_sse(tmp_path: Path) -> None:
    client, key_a, key_b = _make_client(tmp_path)
    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}

    payload = {
        "primary_region": "eu-central-1",
        "replica_regions": ["eu-west-1"],
        "gdpr_eu_pinned": True,
        "local_pop_hop_ms": 7.5,
        "crdt_key_updates": {"policy": "rev-42"},
    }

    # Missing Idempotency-Key -> 400
    assert client.post(ROUTE_PREFIX, json=payload, headers=headers_a).status_code == 400

    # Create 201, replay 200, conflict 409
    created = client.post(
        ROUTE_PREFIX, json=payload, headers={**headers_a, "Idempotency-Key": "f77-k1"}
    )
    assert created.status_code == 201
    assert created.json()["created"] is True
    rec_id = created.json()["item"]["id"]

    replay = client.post(
        ROUTE_PREFIX, json=payload, headers={**headers_a, "Idempotency-Key": "f77-k1"}
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False

    conflict = client.post(
        ROUTE_PREFIX,
        json={**payload, "local_pop_hop_ms": 10.0},
        headers={**headers_a, "Idempotency-Key": "f77-k1"},
    )
    assert conflict.status_code == 409

    # Cross-tenant isolation -> 404
    assert client.get(f"{ROUTE_PREFIX}/{rec_id}", headers=headers_b).status_code == 404
    assert client.get(f"{ROUTE_PREFIX}/{rec_id}", headers=headers_a).status_code == 200

    # Optimistic locking update 200 & stale version 409
    upd = client.patch(
        f"{ROUTE_PREFIX}/{rec_id}",
        json={"expected_version": 1, "status": "archived"},
        headers=headers_a,
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2
    assert upd.json()["item"]["status"] == "archived"

    stale = client.patch(
        f"{ROUTE_PREFIX}/{rec_id}",
        json={"expected_version": 1, "status": "synced"},
        headers=headers_a,
    )
    assert stale.status_code == 409

    # SSE GET /stream returns CloudEvents for tenant_a only
    sse_a = client.get(f"{ROUTE_PREFIX}/stream", headers=headers_a)
    assert sse_a.status_code == 200
    assert sse_a.headers["content-type"].startswith("text/event-stream")
    assert "event: sync" in sse_a.text
    assert rec_id in sse_a.text

    sse_b = client.get(f"{ALIAS_PREFIX}/stream", headers=headers_b)
    assert sse_b.status_code == 200
    assert rec_id not in sse_b.text

    # Delete and verify removal
    assert (
        client.delete(f"{ROUTE_PREFIX}/{rec_id}", headers=headers_a).status_code == 200
    )
    assert client.get(f"{ROUTE_PREFIX}/{rec_id}", headers=headers_a).status_code == 404
