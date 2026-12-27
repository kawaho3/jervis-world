"""Comprehensive pytest suite for Batch 12 (R38-F56 Geo-Pinned Sovereign Egress)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch12_f56_routes import ALIAS_PREFIX, ROUTE_PREFIX, router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch12_f56.db")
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


def test_f56_health_and_auth_enforcement(tmp_path: Path) -> None:
    client, _key_a, _key_b = _make_app(tmp_path)

    health = client.get(f"{ROUTE_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F56"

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


def test_f56_valid_routing_gdpr_dpdp_sama(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)
    cases = [
        ("GDPR", ["DE", "FR"], "DE", "https://eu.provider.internal/v1", 42.5),
        ("DPDP", ["IN"], "IN", "https://in.provider.internal/v1", 18.0),
        ("SAMA", ["SA"], "SA", "https://sa.provider.internal/v1", 29.3),
    ]
    for regime, allowed, target, endpoint, latency in cases:
        resp = client.post(
            ROUTE_PREFIX,
            json={
                "compliance_regime": regime,
                "allowed_iso_countries": allowed,
                "target_iso_country": target,
                "provider_endpoint": endpoint,
                "tunnel_latency_ms": latency,
            },
            headers={
                "Authorization": f"Bearer {key_a}",
                "Idempotency-Key": f"f56-{regime.lower()}-ok",
            },
        )
        assert resp.status_code == 201
        body = resp.json()
        assert body["created"] is True
        item = body["item"]
        assert item["compliance_regime"] == regime
        assert item["target_iso_country"] == target
        assert item["tunnel_node"] == f"r28-iso-{target.lower()}-primary"
        assert item["regional_pool"] == f"r28-{regime.lower()}-pool"
        assert item["regional_pool_failover"] is False
        assert item["status"] == "routed"
        assert item["version"] == 1
        assert len(item["payload_hash"]) == 64
        assert len(item["audit_checksum"]) == 64
        assert body["event"]["specversion"] == "1.0"


def test_f56_unapproved_geo_exit_blocked(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)

    not_in_regime = client.post(
        ROUTE_PREFIX,
        json={
            "compliance_regime": "GDPR",
            "allowed_iso_countries": ["DE", "US"],
            "target_iso_country": "US",
            "provider_endpoint": "https://us.provider.internal/v1",
            "tunnel_latency_ms": 20.0,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f56-bad-regime-iso",
        },
    )
    assert not_in_regime.status_code == 400
    assert not_in_regime.headers.get("cache-control") == "no-store"

    not_in_tenant_allowlist = client.post(
        ROUTE_PREFIX,
        json={
            "compliance_regime": "GDPR",
            "allowed_iso_countries": ["DE"],
            "target_iso_country": "FR",
            "provider_endpoint": "https://fr.provider.internal/v1",
            "tunnel_latency_ms": 25.0,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f56-bad-allowlist",
        },
    )
    assert not_in_tenant_allowlist.status_code == 400

    bad_regime = client.post(
        ROUTE_PREFIX,
        json={
            "compliance_regime": "HIPAA",
            "allowed_iso_countries": ["US"],
            "target_iso_country": "US",
            "provider_endpoint": "https://us.provider.internal/v1",
            "tunnel_latency_ms": 15.0,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f56-bad-regime",
        },
    )
    assert bad_regime.status_code == 400


def test_f56_tunnel_latency_failover_and_idempotency(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)
    payload = {
        "compliance_regime": "GDPR",
        "allowed_iso_countries": ["DE", "NL"],
        "target_iso_country": "DE",
        "provider_endpoint": "https://de.provider.internal/v1",
        "tunnel_latency_ms": 310.0,
    }
    first = client.post(
        f"{ROUTE_PREFIX}/execute",
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f56-lag-1",
        },
    )
    assert first.status_code == 201
    item = first.json()["item"]
    assert item["regional_pool_failover"] is True
    assert item["tunnel_node"] == "r28-pool-de-edge"
    assert item["status"] == "pool_failover"

    replay = client.post(
        ROUTE_PREFIX,
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f56-lag-1",
        },
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item["id"]

    conflict_payload = dict(payload, tunnel_latency_ms=40.0)
    conflict = client.post(
        ROUTE_PREFIX,
        json=conflict_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f56-lag-1",
        },
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"


def test_f56_isolation_locking_stream_and_delete(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    created = client.post(
        ROUTE_PREFIX,
        json={
            "compliance_regime": "DPDP",
            "allowed_iso_countries": ["IN"],
            "target_iso_country": "IN",
            "provider_endpoint": "https://in.provider.internal/v1",
            "tunnel_latency_ms": 35.0,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f56-life-1",
        },
    )
    assert created.status_code == 201
    record_id = created.json()["item"]["id"]

    # Cross-tenant isolation returns 404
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

    # Optimistic locking conflict 409 and valid update 200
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

    # SSE stream
    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json={
            "compliance_regime": "SAMA",
            "allowed_iso_countries": ["SA"],
            "target_iso_country": "SA",
            "provider_endpoint": "https://sa.provider.internal/v1",
            "tunnel_latency_ms": 50.0,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f56-sse-1",
        },
    )
    assert sse.status_code == 200
    assert "event: started" in sse.text
    assert "event: completed" in sse.text

    # Delete without resurrection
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
