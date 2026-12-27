"""Tests for R38-F13: R03 CloudEvents & Durable Workflow Bridge."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch1._shared import AdaptiveTokenBucketLimiter
from openjarvis.core.batch3.f13_workflow_bridge import (
    EVENT_TYPE_F13,
    WorkflowBridgeRepository,
    verify_signature,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch3_f13_routes import ALIAS_PREFIX, ROUTE_PREFIX, router

SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


@pytest.fixture()
def env(tmp_path: Path):
    db_path = tmp_path / "f13_test.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(auth_repo, signing_secret=SIGNING_SECRET)
    repo = WorkflowBridgeRepository(db_path)

    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.state.batch3_f13_repo = repo
    app.include_router(router)

    key_a_writer = auth_repo.create_api_key(
        tenant_id="tenant-a", actor_id="alice", roles=("writer",)
    )
    key_b_writer = auth_repo.create_api_key(
        tenant_id="tenant-b", actor_id="bob", roles=("writer",)
    )

    client = TestClient(app)
    yield {
        "client": client,
        "app": app,
        "repo": repo,
        "auth_repo": auth_repo,
        "guard": guard,
        "db_path": db_path,
        "headers_a": {"Authorization": f"Bearer {key_a_writer}"},
        "headers_b": {"Authorization": f"Bearer {key_b_writer}"},
    }
    repo.close()
    auth_repo.close()


def test_health_and_unauthenticated_401(env) -> None:
    client = env["client"]

    health = client.get(f"{ROUTE_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F13"

    alias_health = client.get(f"{ALIAS_PREFIX}/health")
    assert alias_health.status_code == 200

    res = client.get(ROUTE_PREFIX)
    assert res.status_code == 401
    assert res.headers.get("cache-control") == "no-store"

    # Spoofed raw headers must never grant access
    spoof = client.get(
        ROUTE_PREFIX,
        headers={
            "x-tenant-id": "tenant-a",
            "x-actor-id": "alice",
            "x-actor-roles": "admin",
        },
    )
    assert spoof.status_code == 401
    assert spoof.headers.get("cache-control") == "no-store"


def test_enqueue_cloudevent_and_hmac_verification(env) -> None:
    client = env["client"]
    headers = {**env["headers_a"], "Idempotency-Key": "idem-enqueue-1"}
    payload = {
        "workflow_id": "wf-order-123",
        "event_type": EVENT_TYPE_F13,
        "max_attempts": 3,
        "data": {"step": "reserve_inventory", "amount": 42},
    }

    res = client.post(ROUTE_PREFIX, json=payload, headers=headers)
    assert res.status_code == 201
    body = res.json()
    assert body["created"] is True

    item = body["item"]
    assert item["outbox_state"] == "PENDING"
    assert item["delivery_attempts"] == 0
    assert item["event_type"] == EVENT_TYPE_F13

    envelope = body["event"]
    assert envelope["specversion"] == "1.0"
    assert envelope["type"] == EVENT_TYPE_F13
    assert envelope["tenantid"] == "tenant-a"

    # Verify real HMAC-SHA256 using both helper and direct stdlib hmac.compare_digest
    expected_sig = hmac.new(
        SIGNING_SECRET.encode("utf-8"),
        item["cloudevent_json"].encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    assert hmac.compare_digest(item["hmac_signature"], expected_sig)
    assert verify_signature(
        item["cloudevent_json"], item["hmac_signature"], SIGNING_SECRET
    )
    assert not verify_signature(
        item["cloudevent_json"],
        item["hmac_signature"],
        "wrong-secret-32-chars-minimum!!",
    )


def test_outbox_poll_dispatched_and_retry_dead_letter(env) -> None:
    client = env["client"]
    headers = env["headers_a"]

    # 1. Enqueue item that succeeds on poll: PENDING -> DISPATCHED
    r1 = client.post(
        ROUTE_PREFIX,
        json={"workflow_id": "wf-ok", "data": {"n": 1}},
        headers={**headers, "Idempotency-Key": "idem-poll-ok"},
    )
    assert r1.status_code == 201
    id_ok = r1.json()["item"]["id"]

    poll_ok = client.post(
        f"{ROUTE_PREFIX}/poll",
        json={"limit": 10, "outcome": "success", "item_ids": [id_ok]},
        headers=headers,
    )
    assert poll_ok.status_code == 200
    assert poll_ok.json()["dispatched"] == 1
    assert poll_ok.json()["items"][0]["outbox_state"] == "DISPATCHED"
    assert poll_ok.json()["items"][0]["delivery_attempts"] == 1

    # Disallow regression from DISPATCHED -> PENDING
    bad_put = client.put(
        f"{ROUTE_PREFIX}/{id_ok}",
        json={"expected_version": 2, "outbox_state": "PENDING"},
        headers=headers,
    )
    assert bad_put.status_code == 400
    assert bad_put.headers.get("cache-control") == "no-store"

    # 2. Enqueue item with max_attempts=2 and exhaust retries -> DEAD_LETTER
    r2 = client.post(
        ALIAS_PREFIX,
        json={"workflow_id": "wf-retry", "max_attempts": 2, "data": {"n": 2}},
        headers={**headers, "Idempotency-Key": "idem-poll-fail"},
    )
    assert r2.status_code == 201
    id_fail = r2.json()["item"]["id"]

    p1 = client.post(
        f"{ROUTE_PREFIX}/poll",
        json={"outcome": "failure", "item_ids": [id_fail]},
        headers=headers,
    )
    assert p1.status_code == 200
    assert p1.json()["retried"] == 1
    assert p1.json()["items"][0]["outbox_state"] == "PENDING"
    assert p1.json()["items"][0]["delivery_attempts"] == 1

    p2 = client.post(
        f"{ROUTE_PREFIX}/poll",
        json={"outcome": "failure", "item_ids": [id_fail]},
        headers=headers,
    )
    assert p2.status_code == 200
    assert p2.json()["dead_lettered"] == 1
    assert p2.json()["items"][0]["outbox_state"] == "DEAD_LETTER"
    assert p2.json()["items"][0]["delivery_attempts"] == 2

    # Disallow regression from DEAD_LETTER -> DISPATCHED
    bad_dl = client.put(
        f"{ROUTE_PREFIX}/{id_fail}",
        json={"expected_version": 3, "outbox_state": "DISPATCHED"},
        headers=headers,
    )
    assert bad_dl.status_code == 400


def test_idempotency_replay_conflict_and_optimistic_lock(env) -> None:
    client = env["client"]
    headers = {**env["headers_a"], "Idempotency-Key": "idem-dup-1"}
    payload = {"workflow_id": "wf-dup", "data": {"k": "v"}}

    first = client.post(f"{ROUTE_PREFIX}/execute", json=payload, headers=headers)
    assert first.status_code == 201
    item_id = first.json()["item"]["id"]

    replay = client.post(f"{ROUTE_PREFIX}/execute", json=payload, headers=headers)
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item_id

    conflict = client.post(
        f"{ROUTE_PREFIX}/execute",
        json={"workflow_id": "wf-dup", "data": {"k": "different"}},
        headers=headers,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"

    # Optimistic lock: valid update increments version to 2
    upd = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={"expected_version": 1, "outbox_state": "DISPATCHED"},
        headers=env["headers_a"],
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2

    # Stale expected_version -> 409
    stale = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={"expected_version": 1, "outbox_state": "DISPATCHED"},
        headers=env["headers_a"],
    )
    assert stale.status_code == 409
    assert stale.headers.get("cache-control") == "no-store"


def test_cross_tenant_isolation_sse_delete_and_404(env) -> None:
    client = env["client"]

    created = client.post(
        ROUTE_PREFIX,
        json={"workflow_id": "wf-tenant-a", "data": {"secret": "a"}},
        headers={**env["headers_a"], "Idempotency-Key": "idem-tenant-a"},
    )
    assert created.status_code == 201
    item_id = created.json()["item"]["id"]

    # Cross-tenant GET / PUT / DELETE -> 403
    assert (
        client.get(f"{ROUTE_PREFIX}/{item_id}", headers=env["headers_b"]).status_code
        == 403
    )
    assert (
        client.put(
            f"{ROUTE_PREFIX}/{item_id}",
            json={"expected_version": 1, "outbox_state": "DISPATCHED"},
            headers=env["headers_b"],
        ).status_code
        == 403
    )
    assert (
        client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=env["headers_b"]).status_code
        == 403
    )

    # SSE /stream
    stream_res = client.post(
        f"{ROUTE_PREFIX}/stream",
        json={"workflow_id": "wf-stream-1", "data": {"live": True}},
        headers={**env["headers_a"], "Idempotency-Key": "idem-stream-1"},
    )
    assert stream_res.status_code == 200
    assert "text/event-stream" in stream_res.headers.get("content-type", "")
    assert "event: started" in stream_res.text
    assert "event: completed" in stream_res.text
    assert (
        json.loads(
            stream_res.text.split("event: completed\ndata: ")[1].split("\n\n")[0]
        )["outbox_state"]
        == "PENDING"
    )

    # Delete and verify 404
    deleted = client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=env["headers_a"])
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True

    missing = client.get(f"{ROUTE_PREFIX}/{item_id}", headers=env["headers_a"])
    assert missing.status_code == 404
    assert missing.headers.get("cache-control") == "no-store"


def test_rate_limit_returns_429(env) -> None:
    app = env["app"]
    app.state.batch3_f13_repo.limiter = AdaptiveTokenBucketLimiter(
        capacity=1.0, refill_per_second=0.0
    )
    client = env["client"]

    first = client.get(ROUTE_PREFIX, headers=env["headers_a"])
    assert first.status_code == 200

    limited = client.get(ROUTE_PREFIX, headers=env["headers_a"])
    assert limited.status_code == 429
    assert limited.headers.get("cache-control") == "no-store"
