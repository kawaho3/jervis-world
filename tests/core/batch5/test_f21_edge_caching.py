"""Positive & negative integration tests for R38-F21 (Edge Caching)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch5.f21_edge_caching import (
    EVENT_TYPE_F21,
    SingleflightCoalescer,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch5_f21_routes import ALIAS_PREFIX as F21_ALIAS
from openjarvis.server.batch5_f21_routes import ROUTE_PREFIX as F21_PREFIX
from openjarvis.server.batch5_f21_routes import router as f21_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch05_f21.db")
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
    app.include_router(f21_router)
    return TestClient(app), key_a, key_b


def test_f21_auth_required_and_health(tmp_path: Path) -> None:
    client, _key_a, _key_b = _make_app(tmp_path)

    unauth = client.get(F21_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    # Spoofed raw tenant/actor headers must never bypass auth.
    spoofed = client.get(
        F21_ALIAS,
        headers={
            "x-tenant-id": "tenant-alpha",
            "x-actor-id": "actor-a",
            "x-actor-roles": "admin",
        },
    )
    assert spoofed.status_code == 401
    assert spoofed.headers.get("cache-control") == "no-store"

    health = client.get(f"{F21_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F21"
    alias_health = client.get(f"{F21_ALIAS}/health")
    assert alias_health.status_code == 200


def test_f21_sla_met_vs_unmet_and_idempotency(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)
    payload_met = {
        "cache_namespace": "edge-search",
        "cache_key": "query:top-10",
        "baseline_p95_ms": 200.0,
        "optimized_p95_ms": 110.0,
        "coalesced_requests": 4,
        "ttl_seconds": 120,
    }
    headers_met = {
        "Authorization": f"Bearer {key_a}",
        "Idempotency-Key": "f21-met-1",
    }
    created = client.post(F21_PREFIX, json=payload_met, headers=headers_met)
    assert created.status_code == 201
    body = created.json()
    item = body["item"]
    expected_hash = hashlib.sha256(b"edge-search:query:top-10").hexdigest()
    assert item["cache_key_hash"] == expected_hash
    assert item["latency_reduction_pct"] == 45.0
    assert item["sla_met"] is True
    assert item["status"] == "sla_met"
    assert body["event"]["type"] == EVENT_TYPE_F21

    # Idempotent replay returns 200.
    replay = client.post(F21_PREFIX, json=payload_met, headers=headers_met)
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item["id"]

    # Same Idempotency-Key with different payload returns 409.
    conflict = client.post(
        F21_PREFIX,
        json={**payload_met, "optimized_p95_ms": 150.0},
        headers=headers_met,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"

    # SLA unmet (< 40% latency reduction).
    payload_unmet = {
        **payload_met,
        "cache_key": "query:cold-miss",
        "baseline_p95_ms": 100.0,
        "optimized_p95_ms": 75.0,
    }
    unmet = client.post(
        f"{F21_ALIAS}/execute",
        json=payload_unmet,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f21-unmet-1",
        },
    )
    assert unmet.status_code == 201
    unmet_item = unmet.json()["item"]
    assert unmet_item["latency_reduction_pct"] == 25.0
    assert unmet_item["sla_met"] is False
    assert unmet_item["status"] == "sla_unmet"

    # Missing Idempotency-Key returns 400.
    missing_idem = client.post(
        F21_PREFIX,
        json=payload_met,
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert missing_idem.status_code == 400
    assert missing_idem.headers.get("cache-control") == "no-store"


def test_f21_lock_cross_tenant_stream_and_delete(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    payload = {
        "cache_namespace": "edge-completions",
        "cache_key": "prompt:sha1",
        "baseline_p95_ms": 500.0,
        "optimized_p95_ms": 250.0,
        "coalesced_requests": 3,
        "ttl_seconds": 60,
    }
    res = client.post(
        F21_PREFIX,
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f21-life-1",
        },
    )
    assert res.status_code == 201
    item_id = res.json()["item"]["id"]

    # Cross-tenant read / update / delete denied (403).
    hdr_b = {"Authorization": f"Bearer {key_b}"}
    assert client.get(f"{F21_PREFIX}/{item_id}", headers=hdr_b).status_code == 403
    assert (
        client.put(
            f"{F21_PREFIX}/{item_id}",
            json={"expected_version": 1, "status": "archived"},
            headers=hdr_b,
        ).status_code
        == 403
    )
    assert client.delete(f"{F21_PREFIX}/{item_id}", headers=hdr_b).status_code == 403

    # Optimistic lock conflict (409).
    hdr_a = {"Authorization": f"Bearer {key_a}"}
    stale = client.put(
        f"{F21_PREFIX}/{item_id}",
        json={"expected_version": 9, "optimized_p95_ms": 200.0},
        headers=hdr_a,
    )
    assert stale.status_code == 409
    assert stale.headers.get("cache-control") == "no-store"

    # Valid optimistic-lock update bumps version to 2.
    updated = client.put(
        f"{F21_ALIAS}/items/{item_id}",
        json={"expected_version": 1, "optimized_p95_ms": 350.0},
        headers=hdr_a,
    )
    assert updated.status_code == 200
    assert updated.json()["item"]["version"] == 2
    assert updated.json()["item"]["latency_reduction_pct"] == 30.0
    assert updated.json()["item"]["sla_met"] is False

    # SSE stream endpoint.
    sse = client.post(
        f"{F21_PREFIX}/stream",
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f21-sse-1",
        },
    )
    assert sse.status_code == 200
    assert sse.headers["content-type"].startswith("text/event-stream")
    assert "event: started" in sse.text
    assert "event: metrics" in sse.text
    assert "event: completed" in sse.text

    # Delete + 404.
    deleted = client.delete(f"{F21_PREFIX}/{item_id}", headers=hdr_a)
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "id": item_id}
    assert client.get(f"{F21_PREFIX}/{item_id}", headers=hdr_a).status_code == 404


def test_f21_singleflight_coalescer_caches_value() -> None:
    coalescer = SingleflightCoalescer()
    calls = 0

    def _compute() -> str:
        nonlocal calls
        calls += 1
        return "computed-value"

    val_1, shared_1, _ = coalescer.do("ns:k1", ttl_seconds=60, fn=_compute)
    val_2, shared_2, _ = coalescer.do("ns:k1", ttl_seconds=60, fn=_compute)
    assert val_1 == "computed-value"
    assert val_2 == "computed-value"
    assert shared_1 is False
    assert shared_2 is True
    assert calls == 1

    coalescer.invalidate("ns:k1")
    val_3, shared_3, _ = coalescer.do("ns:k1", ttl_seconds=60, fn=_compute)
    assert val_3 == "computed-value"
    assert shared_3 is False
    assert calls == 2


def test_namespace_boundaries_are_unambiguous() -> None:
    from openjarvis.core.batch5.f21_edge_caching import compute_cache_key_hash

    pairs = [("a:b", "c"), ("a", "b:c"), ("v2@a", "b:c"), ("v2@a:b", "c")]
    assert len({compute_cache_key_hash(*pair) for pair in pairs}) == len(pairs)


def test_invalidation_detaches_running_producer() -> None:
    cache = SingleflightCoalescer()

    def old_read() -> str:
        # A change arrives between reading the value and publishing it.
        cache.invalidate("page")
        return "stale"

    assert cache.do("page", 60, old_read)[0] == "stale"
    assert cache.do("page", 60, lambda: "current") == ("current", False, 1)


def test_invalidated_producer_cannot_overwrite_replacement() -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    cache = SingleflightCoalescer()
    barrier = Barrier(2, timeout=5)

    def old_read() -> str:
        barrier.wait()
        barrier.wait()
        return "old"

    with ThreadPoolExecutor(max_workers=2) as workers:
        old = workers.submit(cache.do, "page", 60, old_read)
        barrier.wait()
        cache.invalidate("page")
        fresh = workers.submit(cache.do, "page", 60, lambda: "fresh")
        try:
            assert fresh.result(timeout=2) == ("fresh", False, 1)
        finally:
            barrier.wait()
        assert old.result(timeout=2) == ("old", False, 1)
    assert cache.do("page", 60, lambda: "unexpected") == ("fresh", True, 1)
