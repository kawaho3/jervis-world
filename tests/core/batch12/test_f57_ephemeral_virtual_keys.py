"""Positive & negative integration tests for Batch 12 (R38-F57)."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch12.f57_ephemeral_virtual_keys import (
    EphemeralVirtualKeyRepository,
    mint_test_oidc_jwt,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch12_f57_routes import ROUTE_PREFIX as F57_PREFIX
from openjarvis.server.batch12_f57_routes import router as f57_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"
TEST_OIDC_SECRET = "test-oidc-hmac-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str, str]:
    db_path = str(tmp_path / "batch12_f57.db")
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(auth_repo, signing_secret=TEST_SIGNING_SECRET)
    key_a = auth_repo.create_api_key(
        tenant_id="tenant-alpha", actor_id="actor-a", roles=["admin"]
    )
    key_b = auth_repo.create_api_key(
        tenant_id="tenant-beta", actor_id="actor-b", roles=["admin"]
    )
    repo = EphemeralVirtualKeyRepository(
        db_path, oidc_verification_secret=TEST_OIDC_SECRET
    )
    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.state.batch12_f57_repo = repo
    app.include_router(f57_router)
    return TestClient(app), key_a, key_b, db_path


def test_f57_unauth_and_forged_jwt(tmp_path: Path) -> None:
    client, key_a, _key_b, _db_path = _make_app(tmp_path)
    unauth = client.get(F57_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    bad_format = client.post(
        F57_PREFIX,
        json={
            "oidc_jwt": "not-a-valid-jwt",
            "oidc_issuer": "https://idp.example.com",
            "oidc_subject": "user-123",
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f57-bad-1"},
    )
    assert bad_format.status_code == 400
    assert bad_format.headers.get("cache-control") == "no-store"

    forged = mint_test_oidc_jwt(
        "user-123", "https://idp.example.com", "wrong-secret-key-forged"
    )
    bad_sig = client.post(
        F57_PREFIX,
        json={
            "oidc_jwt": forged,
            "oidc_issuer": "https://idp.example.com",
            "oidc_subject": "user-123",
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f57-bad-2"},
    )
    assert bad_sig.status_code == 400


def test_f57_exchange_idempotency_jwks_and_lifecycle(tmp_path: Path) -> None:
    client, key_a, key_b, db_path = _make_app(tmp_path)
    jwt_token = mint_test_oidc_jwt(
        "alice@example.com", "https://idp.example.com", TEST_OIDC_SECRET
    )
    req_body = {
        "oidc_jwt": jwt_token,
        "oidc_issuer": "https://idp.example.com",
        "oidc_subject": "alice@example.com",
        "ttl_seconds": 900,
        "scopes": ["inference:read", "inference:write"],
    }

    created = client.post(
        F57_PREFIX,
        json=req_body,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f57-k1"},
    )
    assert created.status_code == 201
    data = created.json()
    assert data["created"] is True
    raw_key = data["ephemeral_key_once"]
    assert raw_key.startswith("sk-jarvis-")
    item = data["item"]
    assert item["key_sha256"] == hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    assert item["key_prefix"] == raw_key[:14]
    assert item["mint_latency_ms"] < 10.0
    assert raw_key not in str(item)

    with sqlite3.connect(db_path) as conn:
        row_dump = str(
            conn.execute(
                "SELECT * FROM jervis_world_virtual_keys_f57 WHERE id = ?",
                (item["id"],),
            ).fetchone()
        )
    assert raw_key not in row_dump

    # Idempotency replay returns 200 without ephemeral_key_once.
    replay = client.post(
        F57_PREFIX,
        json=req_body,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f57-k1"},
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert "ephemeral_key_once" not in replay.json()

    # Idempotency conflict returns 409 for different payload.
    conflict_body = dict(req_body, ttl_seconds=1200)
    conflict = client.post(
        F57_PREFIX,
        json=conflict_body,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f57-k1"},
    )
    assert conflict.status_code == 409

    # Cross-tenant isolation returns 404.
    assert (
        client.get(
            f"{F57_PREFIX}/{item['id']}",
            headers={"Authorization": f"Bearer {key_b}"},
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"{F57_PREFIX}/{item['id']}",
            json={"expected_version": 1, "status": "revoked"},
            headers={"Authorization": f"Bearer {key_b}"},
        ).status_code
        == 404
    )

    # Optimistic locking revoke 200 and stale version 409.
    stale = client.patch(
        f"{F57_PREFIX}/{item['id']}",
        json={"expected_version": 9, "status": "revoked"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert stale.status_code == 409

    revoked = client.patch(
        f"{F57_PREFIX}/{item['id']}",
        json={"expected_version": 1, "status": "revoked"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert revoked.status_code == 200
    assert revoked.json()["item"]["status"] == "revoked"
    assert revoked.json()["item"]["version"] == 2

    # 15m cached JWKS fallback succeeds at 600s and fails 400 at 1200s.
    jwks_ok = client.post(
        F57_PREFIX,
        json={
            **req_body,
            "idp_outage_mode": True,
            "jwks_cache_age_seconds": 600,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f57-jwks-ok"},
    )
    assert jwks_ok.status_code == 201
    assert jwks_ok.json()["item"]["jwks_cached_fallback"] is True

    jwks_fail = client.post(
        F57_PREFIX,
        json={
            **req_body,
            "idp_outage_mode": True,
            "jwks_cache_age_seconds": 1200,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f57-jwks-bad"},
    )
    assert jwks_fail.status_code == 400

    # SSE stream endpoint.
    sse = client.post(
        f"{F57_PREFIX}/stream",
        json=req_body,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f57-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text

    # Delete without resurrection.
    deleted = client.delete(
        f"{F57_PREFIX}/{item['id']}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert (
        client.get(
            f"{F57_PREFIX}/{item['id']}",
            headers={"Authorization": f"Bearer {key_a}"},
        ).status_code
        == 404
    )
