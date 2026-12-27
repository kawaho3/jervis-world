"""Tests for R38-F16: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch1._shared import canonical_json
from openjarvis.core.batch4.f16_openapi_sdk import (
    EVENT_TYPE_F16,
    OpenAPISDKRepository,
)
from openjarvis.core.platform_auth import (
    PlatformAuthGuard,
    SQLiteAuthRepository,
)
from openjarvis.server.batch4_f16_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
    router,
)


def _build_client(
    tmp_path: Path,
) -> tuple[TestClient, dict[str, str], dict[str, str]]:
    db_path = tmp_path / "f16_test.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(
        auth_repo,
        signing_secret="test-signing-secret-must-be-32-chars-minimum",
    )
    key_a = auth_repo.create_api_key(
        tenant_id="tenant-a",
        actor_id="alice",
        roles=["admin"],
    )
    key_b = auth_repo.create_api_key(
        tenant_id="tenant-b",
        actor_id="bob",
        roles=["admin"],
    )

    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.state.batch4_f16_repo = OpenAPISDKRepository(db_path)
    app.include_router(router)

    client = TestClient(app)
    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}
    return client, headers_a, headers_b


def _sample_payload() -> dict[str, Any]:
    return {
        "contract_version": "v1.0.3",
        "sdk_language": "python",
        "openapi_paths": {
            "/v1/items": ["GET", "POST"],
            "/v1/items/{id}": ["GET", "PUT", "DELETE"],
        },
        "grant_scopes": ["openapi:read", "sdk:generate"],
        "api_key_prefix": "jw_live_",
        "is_frozen": True,
        "metadata": {"owner": "platform-api"},
    }


def test_f16_unauthenticated_401_no_store(tmp_path: Path) -> None:
    client, _, _ = _build_client(tmp_path)
    resp = client.get(ROUTE_PREFIX)
    assert resp.status_code == 401
    assert resp.headers.get("cache-control") == "no-store"

    # Spoofed identity headers must never bypass authentication.
    spoof = client.get(
        f"{ALIAS_PREFIX}/items",
        headers={
            "x-tenant-id": "tenant-a",
            "x-actor-id": "admin",
            "x-actor-roles": "admin",
        },
    )
    assert spoof.status_code == 401
    assert spoof.headers.get("cache-control") == "no-store"


def test_f16_create_schema_digest_and_cloudevent(tmp_path: Path) -> None:
    client, headers_a, _ = _build_client(tmp_path)
    health = client.get(f"{ALIAS_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F16"

    payload = _sample_payload()
    resp = client.post(
        f"{ROUTE_PREFIX}/execute",
        headers={**headers_a, "Idempotency-Key": "idem-f16-1"},
        json=payload,
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F16

    expected_canonical = canonical_json(
        {
            "/v1/items": ["GET", "POST"],
            "/v1/items/{id}": ["DELETE", "GET", "PUT"],
        }
    )
    expected_digest = hashlib.sha256(expected_canonical.encode("utf-8")).hexdigest()

    item = body["item"]
    assert item["contract_version"] == "v1.0.3"
    assert item["sdk_language"] == "python"
    assert item["is_frozen"] is True
    assert item["schema_digest"] == expected_digest
    assert item["sdk_stub"]["client_class"] == "JervisWorldV1Client"
    assert item["sdk_stub"]["methods_count"] == 5
    assert item["sdk_stub"]["schema_digest"] == expected_digest


def test_f16_validation_and_frozen_breaking_change_400(
    tmp_path: Path,
) -> None:
    client, headers_a, _ = _build_client(tmp_path)

    bad_ver = _sample_payload()
    bad_ver["contract_version"] = "v2.0.0"
    resp_ver = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-bad-ver"},
        json=bad_ver,
    )
    assert resp_ver.status_code == 400
    assert resp_ver.headers.get("cache-control") == "no-store"

    create = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-frozen"},
        json=_sample_payload(),
    )
    assert create.status_code == 201
    item_id = create.json()["item"]["id"]

    # Removing an existing method on a frozen contract must fail with 400.
    breaking = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=headers_a,
        json={
            "expected_version": 1,
            "openapi_paths": {
                "/v1/items": ["GET"],
                "/v1/items/{id}": ["GET", "PUT", "DELETE"],
            },
        },
    )
    assert breaking.status_code == 400
    assert breaking.headers.get("cache-control") == "no-store"
    assert breaking.json()["detail"]["code"] == "VALIDATION_ERROR"

    # Additive non-breaking change succeeds.
    additive = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=headers_a,
        json={
            "expected_version": 1,
            "openapi_paths": {
                "/v1/items": ["GET", "POST"],
                "/v1/items/{id}": ["GET", "PUT", "DELETE"],
                "/v1/health": ["GET"],
            },
        },
    )
    assert additive.status_code == 200
    assert additive.json()["item"]["version"] == 2
    assert additive.json()["item"]["sdk_stub"]["methods_count"] == 6


def test_f16_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    client, headers_a, _ = _build_client(tmp_path)
    payload = _sample_payload()

    first = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-same"},
        json=payload,
    )
    assert first.status_code == 201
    assert first.json()["created"] is True

    replay = client.post(
        f"{ALIAS_PREFIX}/execute",
        headers={**headers_a, "Idempotency-Key": "idem-same"},
        json=payload,
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == first.json()["item"]["id"]

    mutated = _sample_payload()
    mutated["sdk_language"] = "typescript"
    conflict = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-same"},
        json=mutated,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"
    assert conflict.json()["detail"]["code"] == "IDEMPOTENCY_CONFLICT"


def test_f16_optimistic_lock_cross_tenant_stream_and_delete(
    tmp_path: Path,
) -> None:
    client, headers_a, headers_b = _build_client(tmp_path)

    create = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-lifecycle"},
        json=_sample_payload(),
    )
    assert create.status_code == 201
    item_id = create.json()["item"]["id"]

    # Cross-tenant isolation: read, update, delete all 403.
    r_get = client.get(f"{ROUTE_PREFIX}/{item_id}", headers=headers_b)
    assert r_get.status_code == 403
    r_put = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=headers_b,
        json={"expected_version": 1, "status": "deprecated"},
    )
    assert r_put.status_code == 403
    r_del = client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=headers_b)
    assert r_del.status_code == 403

    # Optimistic lock update: v1 -> v2 succeeds, stale v1 -> 409.
    upd = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers=headers_a,
        json={"expected_version": 1, "status": "active"},
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2

    stale = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers=headers_a,
        json={"expected_version": 1, "status": "revoked"},
    )
    assert stale.status_code == 409
    assert stale.json()["detail"]["code"] == "VERSION_CONFLICT"

    # SSE stream endpoint.
    stream = client.post(
        f"{ROUTE_PREFIX}/stream",
        headers={**headers_a, "Idempotency-Key": "idem-stream-1"},
        json=_sample_payload(),
    )
    assert stream.status_code == 200
    assert "text/event-stream" in stream.headers.get("content-type", "")
    assert "event: started" in stream.text
    assert "event: completed" in stream.text

    # Delete and verify 404.
    deleted = client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=headers_a)
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "id": item_id}
    after = client.get(f"{ROUTE_PREFIX}/{item_id}", headers=headers_a)
    assert after.status_code == 404
