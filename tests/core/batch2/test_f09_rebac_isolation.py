"""Positive & negative integration tests for Batch 02 R38-F09 ReBAC Isolation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch1._shared import AdaptiveTokenBucketLimiter
from openjarvis.core.batch2.f09_rebac_isolation import (
    EVENT_TYPE_F09,
    evaluate_rebac_permission,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch2_f09_routes import ALIAS_PREFIX, ROUTE_PREFIX, router


def _hdr(api_key: str, idem: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {api_key}"}
    if idem is not None:
        headers["Idempotency-Key"] = idem
    return headers


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, Any]:
    db_path = tmp_path / "batch2_f09.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    secret = "test-signing-secret-0123456789abcdef0123456789abcdef"
    guard = PlatformAuthGuard(auth_repo, signing_secret=secret)

    alpha_admin = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice-admin",
        roles=["admin"],
    )
    alpha_writer = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice-writer",
        roles=["writer"],
    )
    alpha_reader = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice-reader",
        roles=["reader"],
    )
    beta_admin = auth_repo.create_api_key(
        tenant_id="tenant-beta",
        actor_id="bob-admin",
        roles=["admin"],
    )

    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.include_router(router)

    return {
        "app": app,
        "client": TestClient(app),
        "alpha_admin": alpha_admin,
        "alpha_writer": alpha_writer,
        "alpha_reader": alpha_reader,
        "beta_admin": beta_admin,
    }


def test_health_on_primary_and_alias_prefixes(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    for prefix in (ROUTE_PREFIX, ALIAS_PREFIX):
        resp = client.get(f"{prefix}/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["feature"] == "R38-F09"
        assert body["rebac_enabled"] is True


def test_unauthenticated_and_spoofed_headers_rejected(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    for prefix in (ROUTE_PREFIX, ALIAS_PREFIX):
        resp = client.get(
            prefix,
            headers={
                "X-Tenant-Id": "tenant-alpha",
                "X-Actor-Roles": "admin",
            },
        )
        assert resp.status_code == 401
        assert resp.headers.get("cache-control") == "no-store"


def test_reader_forbidden_and_missing_idempotency_key_400(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    alpha_reader: str = env["alpha_reader"]
    alpha_writer: str = env["alpha_writer"]

    r_denied = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_reader, "k-denied"),
        json={
            "subject": "user:alice",
            "relation": "viewer",
            "resource": "agent:alpha",
            "check_permission": "read",
        },
    )
    assert r_denied.status_code == 403
    assert r_denied.headers.get("cache-control") == "no-store"

    r_missing = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_writer),
        json={
            "subject": "user:alice",
            "relation": "viewer",
            "resource": "agent:alpha",
            "check_permission": "read",
        },
    )
    assert r_missing.status_code == 400
    assert r_missing.json()["detail"]["code"] == "MISSING_IDEMPOTENCY_KEY"
    assert r_missing.headers.get("cache-control") == "no-store"


def test_rebac_permission_evaluation_matrix() -> None:
    for perm in ("read", "write", "execute", "admin"):
        assert evaluate_rebac_permission("owner", perm) == "ALLOW"
        assert evaluate_rebac_permission("owner", perm, status="REVOKED") == "DENY"

    assert evaluate_rebac_permission("editor", "read") == "ALLOW"
    assert evaluate_rebac_permission("editor", "write") == "ALLOW"
    assert evaluate_rebac_permission("editor", "execute") == "DENY"
    assert evaluate_rebac_permission("editor", "admin") == "DENY"

    assert evaluate_rebac_permission("executor", "read") == "ALLOW"
    assert evaluate_rebac_permission("executor", "execute") == "ALLOW"
    assert evaluate_rebac_permission("executor", "write") == "DENY"
    assert evaluate_rebac_permission("executor", "admin") == "DENY"

    assert evaluate_rebac_permission("viewer", "read") == "ALLOW"
    assert evaluate_rebac_permission("viewer", "write") == "DENY"
    assert evaluate_rebac_permission("viewer", "execute") == "DENY"
    assert evaluate_rebac_permission("viewer", "admin") == "DENY"


def test_crud_idempotency_optimistic_lock_and_tenant_isolation(
    env: dict[str, Any],
) -> None:
    client: TestClient = env["client"]
    alpha_admin: str = env["alpha_admin"]
    alpha_reader: str = env["alpha_reader"]
    beta_admin: str = env["beta_admin"]

    payload = {
        "subject": "user:alice",
        "relation": "executor",
        "resource": "agent:alpha",
        "check_permission": "execute",
    }

    # Create (201)
    r1 = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, "k-f09-1"),
        json=payload,
    )
    assert r1.status_code == 201
    body1 = r1.json()
    assert body1["created"] is True
    item = body1["item"]
    item_id = item["id"]
    assert item["decision"] == "ALLOW"
    assert item["status"] == "ACTIVE"
    assert item["version"] == 1
    assert body1["event"]["specversion"] == "1.0"
    assert body1["event"]["type"] == EVENT_TYPE_F09

    # Create denied decision (201)
    r_deny_perm = client.post(
        ALIAS_PREFIX,
        headers=_hdr(alpha_admin, "k-f09-deny"),
        json={
            "subject": "user:eve",
            "relation": "viewer",
            "resource": "agent:alpha",
            "check_permission": "admin",
        },
    )
    assert r_deny_perm.status_code == 201
    assert r_deny_perm.json()["item"]["decision"] == "DENY"

    # Idempotent replay (200)
    r2 = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, "k-f09-1"),
        json=payload,
    )
    assert r2.status_code == 200
    assert r2.json()["created"] is False
    assert r2.json()["item"]["id"] == item_id

    # Idempotency conflict (409)
    r_conflict = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, "k-f09-1"),
        json={
            "subject": "user:alice",
            "relation": "viewer",
            "resource": "agent:alpha",
            "check_permission": "write",
        },
    )
    assert r_conflict.status_code == 409
    assert r_conflict.headers.get("cache-control") == "no-store"

    # Extra forbidden field rejected (422)
    r_extra = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, "k-f09-extra"),
        json={**payload, "unexpected": True},
    )
    assert r_extra.status_code == 422

    # List scoped to tenant
    r_list_alpha = client.get(ROUTE_PREFIX, headers=_hdr(alpha_reader))
    assert r_list_alpha.status_code == 200
    assert r_list_alpha.json()["count"] == 2
    r_list_beta = client.get(ROUTE_PREFIX, headers=_hdr(beta_admin))
    assert r_list_beta.status_code == 200
    assert r_list_beta.json()["count"] == 0

    # Optimistic lock conflict (409)
    r_bad_ver = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=_hdr(alpha_admin),
        json={"expected_version": 99, "status": "REVOKED"},
    )
    assert r_bad_ver.status_code == 409
    assert r_bad_ver.headers.get("cache-control") == "no-store"

    # Valid update downgrades relation -> DENY for execute (200)
    r_upd = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=_hdr(alpha_admin),
        json={"expected_version": 1, "relation": "viewer", "status": "ACTIVE"},
    )
    assert r_upd.status_code == 200
    upd_item = r_upd.json()["item"]
    assert upd_item["version"] == 2
    assert upd_item["relation"] == "viewer"
    assert upd_item["decision"] == "DENY"

    # Revoke flips to REVOKED / DENY
    r_rev = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=_hdr(alpha_admin),
        json={"expected_version": 2, "relation": "owner", "status": "REVOKED"},
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["item"]["version"] == 3
    assert r_rev.json()["item"]["decision"] == "DENY"

    # Cross-tenant read/update/delete denied (403)
    for resp in (
        client.get(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(beta_admin)),
        client.put(
            f"{ROUTE_PREFIX}/{item_id}",
            headers=_hdr(beta_admin),
            json={"expected_version": 3, "status": "ACTIVE"},
        ),
        client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(beta_admin)),
    ):
        assert resp.status_code == 403
        assert resp.headers.get("cache-control") == "no-store"

    # Delete (200) and non-resurrection (404)
    r_del = client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(alpha_admin))
    assert r_del.status_code == 200
    assert r_del.json() == {"deleted": True, "id": item_id}

    for resp in (
        client.get(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(alpha_admin)),
        client.put(
            f"{ROUTE_PREFIX}/{item_id}",
            headers=_hdr(alpha_admin),
            json={"expected_version": 3, "status": "ACTIVE"},
        ),
        client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(alpha_admin)),
    ):
        assert resp.status_code == 404
        assert resp.headers.get("cache-control") == "no-store"


def test_per_tenant_rate_limiter_returns_429(env: dict[str, Any]) -> None:
    app: FastAPI = env["app"]
    client: TestClient = env["client"]
    alpha_admin: str = env["alpha_admin"]
    beta_admin: str = env["beta_admin"]

    app.state.batch2_f09_limiter = AdaptiveTokenBucketLimiter(
        capacity=2.0,
        refill_per_second=0.0,
    )

    assert client.get(ROUTE_PREFIX, headers=_hdr(alpha_admin)).status_code == 200
    assert client.get(ROUTE_PREFIX, headers=_hdr(alpha_admin)).status_code == 200
    r_429 = client.get(ROUTE_PREFIX, headers=_hdr(alpha_admin))
    assert r_429.status_code == 429
    assert r_429.json()["detail"]["code"] == "RATE_LIMITED"
    assert r_429.headers.get("cache-control") == "no-store"

    # Another tenant has an isolated token bucket
    assert client.get(ROUTE_PREFIX, headers=_hdr(beta_admin)).status_code == 200


def test_sse_stream_endpoint(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    alpha_admin: str = env["alpha_admin"]

    r_sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        headers=_hdr(alpha_admin, "k-f09-sse"),
        json={
            "subject": "user:alice",
            "relation": "owner",
            "resource": "agent:omega",
            "check_permission": "admin",
        },
    )
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.headers["content-type"]
    assert "event: started" in r_sse.text
    assert "event: completed" in r_sse.text
    assert '"decision": "ALLOW"' in r_sse.text
