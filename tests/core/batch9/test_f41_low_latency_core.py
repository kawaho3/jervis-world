"""Positive & negative integration tests for Batch 09 (R38-F41)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch9.f41_low_latency_core import EVENT_TYPE_F41
from openjarvis.core.platform_auth import (
    PlatformAuthGuard,
    SQLiteAuthRepository,
)
from openjarvis.server.batch9_f41_routes import ALIAS_PREFIX, ROUTE_PREFIX
from openjarvis.server.batch9_f41_routes import router as f41_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch09_f41.db")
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
    app.include_router(f41_router)
    return TestClient(app), key_a, key_b


def test_f41_auth_and_low_latency_redaction_sla(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)

    # Unauthenticated request returns 401 with Cache-Control: no-store
    unauth = client.get(ROUTE_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    # Spoofed headers without valid auth must still fail 401
    spoof = client.get(
        ROUTE_PREFIX,
        headers={
            "x-tenant-id": "tenant-alpha",
            "x-actor-id": "actor-a",
            "x-actor-roles": "admin",
        },
    )
    assert spoof.status_code == 401
    assert spoof.headers.get("cache-control") == "no-store"

    raw_prompt = "secret user prompt containing sensitive token"
    expected_sha = hashlib.sha256(raw_prompt.encode("utf-8")).hexdigest()
    payload = {
        "protocol": "openai_sse",
        "upstream_model": "gpt-4o-mini",
        "zero_payload_log": True,
        "p99_proxy_overhead_ms": 4.2,
        "sample_prompt": raw_prompt,
        "metadata": {"region": "us-east-1"},
    }
    headers_a = {
        "Authorization": f"Bearer {key_a}",
        "Idempotency-Key": "f41-k1",
    }

    created = client.post(ROUTE_PREFIX, json=payload, headers=headers_a)
    assert created.status_code == 201
    body = created.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F41
    item = body["item"]
    assert item["protocol"] == "openai_sse"
    assert item["zero_payload_log"] is True
    assert item["sla_met"] is True
    assert item["status"] == "active"
    assert item["payload"]["redacted"] is True
    assert item["payload"]["prompt_sha256"] == expected_sha
    assert "sample_prompt" not in item["payload"]
    item_id = item["id"]

    # Health check on alias prefix
    health = client.get(f"{ALIAS_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F41"

    # Idempotent replay with identical payload returns 200
    replay = client.post(ROUTE_PREFIX, json=payload, headers=headers_a)
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item_id

    # Idempotency key reused with different payload returns 409
    conflict = client.post(
        ROUTE_PREFIX,
        json={**payload, "upstream_model": "claude-3-5-sonnet"},
        headers=headers_a,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"

    # Cross-tenant access denied 403
    forbidden = client.get(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert forbidden.status_code == 403
    assert forbidden.headers.get("cache-control") == "no-store"

    # Optimistic lock conflict returns 409
    stale_put = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={"expected_version": 99, "status": "draining"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert stale_put.status_code == 409
    assert stale_put.headers.get("cache-control") == "no-store"

    # Valid optimistic update bumps version and recomputes SLA
    ok_put = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={
            "expected_version": 1,
            "status": "draining",
            "p99_proxy_overhead_ms": 9.5,
        },
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert ok_put.status_code == 200
    updated_item = ok_put.json()["item"]
    assert updated_item["version"] == 2
    assert updated_item["status"] == "draining"
    assert updated_item["sla_met"] is False

    # Delete and verify 404 thereafter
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


def test_f41_invalid_protocol_and_sse_stream(tmp_path: Path) -> None:
    client, key_a, _ = _make_app(tmp_path)

    # Unsupported protocol rejected with 400
    bad_proto = client.post(
        ROUTE_PREFIX,
        json={
            "protocol": "grpc_raw",
            "upstream_model": "gpt-4o",
            "p99_proxy_overhead_ms": 2.1,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f41-bad-proto",
        },
    )
    assert bad_proto.status_code == 400
    assert bad_proto.headers.get("cache-control") == "no-store"

    # SSE stream endpoint emits started, completed, and cloudevent
    sse = client.post(
        f"{ALIAS_PREFIX}/stream",
        json={
            "protocol": "anthropic_sse",
            "upstream_model": "claude-3-7-sonnet",
            "zero_payload_log": True,
            "p99_proxy_overhead_ms": 3.4,
            "sample_prompt": "do not persist this text",
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f41-sse",
        },
    )
    assert sse.status_code == 200
    assert sse.headers["content-type"].startswith("text/event-stream")
    assert "event: started" in sse.text
    assert "event: completed" in sse.text
    assert "event: cloudevent" in sse.text
    assert "do not persist this text" not in sse.text
