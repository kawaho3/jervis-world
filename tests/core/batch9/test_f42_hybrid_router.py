"""Positive & negative integration tests for R38-F42 Hybrid Router."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch9.f42_hybrid_router import EVENT_TYPE_F42
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch9_f42_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
)
from openjarvis.server.batch9_f42_routes import router as f42_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch09_f42.db")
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
    app.include_router(f42_router)
    return TestClient(app), key_a, key_b


def test_f42_auth_required_and_health(tmp_path: Path) -> None:
    client, _, _ = _make_app(tmp_path)

    unauth = client.get(ROUTE_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    # Spoofed raw headers must never bypass auth.
    spoof = client.get(
        ALIAS_PREFIX,
        headers={
            "x-tenant-id": "tenant-alpha",
            "x-actor-id": "actor-a",
            "x-actor-roles": "admin",
        },
    )
    assert spoof.status_code == 401
    assert spoof.headers.get("cache-control") == "no-store"

    health = client.get(f"{ROUTE_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F42"


def test_f42_pii_pinned_local_even_at_high_complexity(tmp_path: Path) -> None:
    client, key_a, _ = _make_app(tmp_path)
    resp = client.post(
        ROUTE_PREFIX,
        json={
            "complexity_score": 0.99,
            "contains_pii": True,
            "baseline_cloud_cost_usd": 2.0,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "pii-1"},
    )
    assert resp.status_code == 201
    body = resp.json()
    item = body["item"]
    assert item["contains_pii"] is True
    assert item["selected_tier"] in {"local_vllm", "local_sglang"}
    assert item["selected_tier"] != "cloud_frontier"
    assert item["cloud_spend_cut_pct"] >= 50.0
    assert item["sla_met"] is True
    assert body["event"]["type"] == EVENT_TYPE_F42


def test_f42_low_complexity_local_routing_and_spend_cut_sla(tmp_path: Path) -> None:
    client, key_a, _ = _make_app(tmp_path)
    resp = client.post(
        f"{ALIAS_PREFIX}/execute",
        json={
            "complexity_score": 0.40,
            "contains_pii": False,
            "baseline_cloud_cost_usd": 1.6,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "low-1"},
    )
    assert resp.status_code == 201
    item = resp.json()["item"]
    assert item["selected_tier"] == "local_sglang"
    assert item["cloud_spend_cut_pct"] == 62.5
    assert item["sla_met"] is True


def test_f42_invalid_costs_return_400(tmp_path: Path) -> None:
    client, key_a, _ = _make_app(tmp_path)

    zero_baseline = client.post(
        ROUTE_PREFIX,
        json={
            "complexity_score": 0.5,
            "baseline_cloud_cost_usd": 0.0,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "cost-0"},
    )
    assert zero_baseline.status_code == 400
    assert zero_baseline.headers.get("cache-control") == "no-store"

    neg_baseline = client.post(
        ROUTE_PREFIX,
        json={
            "complexity_score": 0.5,
            "baseline_cloud_cost_usd": -1.5,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "cost-neg"},
    )
    assert neg_baseline.status_code == 400

    neg_routed = client.post(
        ROUTE_PREFIX,
        json={
            "complexity_score": 0.5,
            "baseline_cloud_cost_usd": 2.0,
            "estimated_routed_cost_usd": -0.25,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "routed-neg"},
    )
    assert neg_routed.status_code == 400


def test_f42_idempotency_optimistic_lock_tenant_isolation_sse_delete(
    tmp_path: Path,
) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    payload = {
        "complexity_score": 0.85,
        "contains_pii": False,
        "baseline_cloud_cost_usd": 1.0,
    }
    created = client.post(
        ROUTE_PREFIX,
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "idem-1"},
    )
    assert created.status_code == 201
    assert created.json()["item"]["selected_tier"] == "cloud_frontier"
    assert created.json()["item"]["sla_met"] is False
    item_id = created.json()["item"]["id"]

    # Same key + same payload -> 200 idempotent replay
    replay = client.post(
        ROUTE_PREFIX,
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "idem-1"},
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item_id

    # Same key + different payload -> 409 conflict
    conflict = client.post(
        ROUTE_PREFIX,
        json={**payload, "complexity_score": 0.2},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "idem-1"},
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"

    # Cross-tenant GET/PUT/DELETE denied with 403
    assert (
        client.get(
            f"{ROUTE_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )
    assert (
        client.put(
            f"{ROUTE_PREFIX}/{item_id}",
            json={"expected_version": 1, "status": "archived"},
            headers={"Authorization": f"Bearer {key_b}"},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"{ROUTE_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )

    # Optimistic lock conflict -> 409
    stale = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={"expected_version": 9, "status": "overridden"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert stale.status_code == 409

    # Valid optimistic lock update -> 200, version=2
    updated = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={"expected_version": 1, "status": "overridden"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert updated.status_code == 200
    assert updated.json()["item"]["version"] == 2
    assert updated.json()["item"]["status"] == "overridden"

    # SSE stream
    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json={**payload, "complexity_score": 0.3},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "sse-1"},
    )
    assert sse.status_code == 200
    assert "event: started" in sse.text
    assert "event: completed" in sse.text

    # Delete and verify 404 on subsequent GET
    deleted = client.delete(
        f"{ROUTE_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_a}"}
    )
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert (
        client.get(
            f"{ROUTE_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_a}"}
        ).status_code
        == 404
    )
