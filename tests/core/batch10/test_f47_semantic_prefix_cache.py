"""Tests for R38-F47: Semantic Embedding & Prefix Cache."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch10.f47_semantic_prefix_cache import (
    EVENT_TYPE_F47,
    SemanticPrefixCacheRepository,
    compute_prefix_hash,
    compute_tenant_salted_key,
    cosine_similarity,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch10_f47_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
)
from openjarvis.server.batch10_f47_routes import (
    router as f47_router,
)

SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_client(tmp_path: Path) -> tuple[TestClient, SQLiteAuthRepository, str]:
    db_path = str(tmp_path / "f47_test.sqlite3")
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(auth_repo, signing_secret=SIGNING_SECRET)
    repo = SemanticPrefixCacheRepository(db_path)

    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.state.batch10_f47_repo = repo
    app.include_router(f47_router)
    return TestClient(app), auth_repo, db_path


def test_tenant_salted_key_and_cosine_similarity() -> None:
    ph = compute_prefix_hash("system: you are concise")
    key_a = compute_tenant_salted_key(
        tenant_id="tenant-a", prefix_hash=ph, signing_secret=SIGNING_SECRET
    )
    key_b = compute_tenant_salted_key(
        tenant_id="tenant-b", prefix_hash=ph, signing_secret=SIGNING_SECRET
    )
    assert key_a != key_b
    assert len(key_a) == 64

    sim = cosine_similarity([1.0, 0.0, 0.0], [1.0, 0.0, 0.0])
    assert sim == pytest.approx(1.0)
    orth = cosine_similarity([1.0, 0.0], [0.0, 1.0])
    assert orth == pytest.approx(0.0)


def test_health_and_auth_no_store_on_error(tmp_path: Path) -> None:
    client, auth_repo, _ = _make_client(tmp_path)
    reader_key = auth_repo.create_api_key(
        tenant_id="t1", actor_id="u_reader", roles=("reader",)
    )

    for prefix in (ROUTE_PREFIX, ALIAS_PREFIX):
        resp = client.get(f"{prefix}/health")
        assert resp.status_code == 200
        assert resp.json()["feature"] == "R38-F47"

    # Unauthenticated request must fail closed with no-store
    unauth = client.get(
        f"{ROUTE_PREFIX}/items",
        headers={"x-tenant-id": "t1", "x-actor-id": "spoofed"},
    )
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    # Reader cannot write
    forbidden = client.post(
        f"{ROUTE_PREFIX}/execute",
        headers={
            "Authorization": f"Bearer {reader_key}",
            "Idempotency-Key": "k-reader-write",
        },
        json={
            "prefix": "sys",
            "embedding": [0.5, 0.5],
            "response_text": "hello",
            "ttl_seconds": 60,
        },
    )
    assert forbidden.status_code == 403
    assert forbidden.headers.get("cache-control") == "no-store"


def test_crud_idempotency_lookup_and_tenant_isolation(tmp_path: Path) -> None:
    client, auth_repo, _ = _make_client(tmp_path)
    key_a = auth_repo.create_api_key(
        tenant_id="tenant-a", actor_id="actor-a", roles=("writer",)
    )
    key_b = auth_repo.create_api_key(
        tenant_id="tenant-b", actor_id="actor-b", roles=("writer",)
    )
    headers_a = {
        "Authorization": f"Bearer {key_a}",
        "Idempotency-Key": "idem-f47-1",
    }
    headers_b = {"Authorization": f"Bearer {key_b}"}

    body = {
        "prefix": "Summarize Q4 metrics",
        "embedding": [0.8, 0.6, 0.0],
        "response_text": "Revenue grew 22% YoY.",
        "ttl_seconds": 120,
        "metadata": {"model": "test-model"},
    }
    created = client.post(ROUTE_PREFIX, headers=headers_a, json=body)
    assert created.status_code == 201
    data = created.json()
    assert data["created"] is True
    assert data["event"]["type"] == EVENT_TYPE_F47
    item_id = data["item"]["id"]
    assert data["item"]["hit_count"] == 0

    # Idempotent replay returns 200
    replay = client.post(f"{ALIAS_PREFIX}/execute", headers=headers_a, json=body)
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item_id

    # Idempotency conflict returns 409
    bad_replay = client.post(
        ROUTE_PREFIX,
        headers=headers_a,
        json={**body, "response_text": "Different text"},
    )
    assert bad_replay.status_code == 409
    assert bad_replay.headers.get("cache-control") == "no-store"

    # Lookup hit scoped to tenant-a increments hit_count
    lookup_hit = client.post(
        f"{ALIAS_PREFIX}/lookup",
        headers={"Authorization": f"Bearer {key_a}"},
        json={
            "embedding": [0.79, 0.61, 0.0],
            "min_similarity": 0.95,
        },
    )
    assert lookup_hit.status_code == 200
    hit_json = lookup_hit.json()
    assert hit_json["hit"] is True
    assert hit_json["similarity"] > 0.99
    assert hit_json["response_text"] == "Revenue grew 22% YoY."
    assert hit_json["item"]["hit_count"] == 1

    # Tenant-b cannot see tenant-a entry via lookup (even with spoofed header)
    lookup_b = client.post(
        f"{ROUTE_PREFIX}/lookup",
        headers={**headers_b, "x-tenant-id": "tenant-a"},
        json={"embedding": [0.8, 0.6, 0.0], "min_similarity": 0.5},
    )
    assert lookup_b.status_code == 200
    assert lookup_b.json()["hit"] is False

    # Cross-tenant GET/PUT/DELETE denied with 403
    assert client.get(f"{ROUTE_PREFIX}/{item_id}", headers=headers_b).status_code == 403
    assert (
        client.put(
            f"{ROUTE_PREFIX}/{item_id}",
            headers=headers_b,
            json={"expected_version": 1, "status": "stale"},
        ).status_code
        == 403
    )
    assert (
        client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=headers_b).status_code == 403
    )

    # List & optimistic-lock update
    listed = client.get(f"{ALIAS_PREFIX}/items", headers=headers_a)
    assert listed.status_code == 200
    assert listed.json()["count"] == 1

    updated = client.put(
        f"{ROUTE_PREFIX}/items/{item_id}",
        headers={"Authorization": f"Bearer {key_a}"},
        json={"expected_version": 1, "status": "stale", "ttl_seconds": 60},
    )
    assert updated.status_code == 200
    assert updated.json()["item"]["version"] == 2
    assert updated.json()["item"]["status"] == "stale"

    conflict = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers={"Authorization": f"Bearer {key_a}"},
        json={"expected_version": 1, "status": "evicted"},
    )
    assert conflict.status_code == 409

    # Delete succeeds for owner tenant
    deleted = client.delete(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "id": item_id}


def test_validation_ttl_expiry_and_stream(tmp_path: Path) -> None:
    client, auth_repo, db_path = _make_client(tmp_path)
    writer_key = auth_repo.create_api_key(
        tenant_id="t-val", actor_id="u-val", roles=("writer",)
    )
    headers = {"Authorization": f"Bearer {writer_key}", "Idempotency-Key": "k-val-1"}

    # Missing Idempotency-Key
    no_idem = client.post(
        ROUTE_PREFIX,
        headers={"Authorization": f"Bearer {writer_key}"},
        json={"prefix": "p", "embedding": [1.0, 2.0], "response_text": "r"},
    )
    assert no_idem.status_code == 400
    assert no_idem.headers.get("cache-control") == "no-store"

    # Out-of-bounds TTL
    bad_ttl = client.post(
        ROUTE_PREFIX,
        headers=headers,
        json={
            "prefix": "p",
            "embedding": [1.0, 2.0],
            "response_text": "r",
            "ttl_seconds": 5,
        },
    )
    assert bad_ttl.status_code == 400
    assert bad_ttl.headers.get("cache-control") == "no-store"

    # Zero-norm embedding
    zero_vec = client.post(
        ROUTE_PREFIX,
        headers=headers,
        json={
            "prefix": "p",
            "embedding": [0.0, 0.0, 0.0],
            "response_text": "r",
            "ttl_seconds": 60,
        },
    )
    assert zero_vec.status_code == 400

    # Dimension out of [2, 64]
    short_vec = client.post(
        ROUTE_PREFIX,
        headers=headers,
        json={
            "prefix": "p",
            "embedding": [1.0],
            "response_text": "r",
            "ttl_seconds": 60,
        },
    )
    assert short_vec.status_code == 400

    # Stream endpoint creates entry and emits SSE
    stream_resp = client.post(
        f"{ALIAS_PREFIX}/stream",
        headers={
            "Authorization": f"Bearer {writer_key}",
            "Idempotency-Key": "k-stream-1",
        },
        json={
            "prefix": "stream prefix",
            "embedding": [1.0, 0.0],
            "response_text": "streamed answer",
            "ttl_seconds": 30,
        },
    )
    assert stream_resp.status_code == 200
    assert "text/event-stream" in stream_resp.headers["content-type"]
    assert "event: completed" in stream_resp.text

    # Force expiry in SQLite and verify TTL check misses
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE jervis_world_semantic_cache_entries_f47 "
            "SET expires_at = ? WHERE tenant_id = ?",
            (time.time() - 5.0, "t-val"),
        )
        conn.commit()

    expired_lookup = client.post(
        f"{ROUTE_PREFIX}/lookup",
        headers={"Authorization": f"Bearer {writer_key}"},
        json={"embedding": [1.0, 0.0], "min_similarity": 0.5},
    )
    assert expired_lookup.status_code == 200
    assert expired_lookup.json()["hit"] is False
