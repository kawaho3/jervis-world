"""Positive & negative integration tests for Batch 06 R38-F26."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch6.f26_email_edge import (
    verify_dkim_signature,
    verify_reply_token,
)
from openjarvis.core.platform_auth import (
    PlatformAuthGuard,
    SQLiteAuthRepository,
)
from openjarvis.server.batch6_f26_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
)
from openjarvis.server.batch6_f26_routes import (
    router as f26_router,
)

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch06_f26.db")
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
    app.include_router(f26_router)
    return TestClient(app), key_a, key_b


def test_f26_email_edge_auth_and_health(tmp_path: Path) -> None:
    client, _, _ = _make_app(tmp_path)
    health = client.get(f"{ROUTE_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F26"

    unauth = client.get(ROUTE_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    unauth_alias = client.get(ALIAS_PREFIX)
    assert unauth_alias.status_code == 401
    assert unauth_alias.headers.get("cache-control") == "no-store"


def test_f26_email_edge_lifecycle_signing_and_isolation(
    tmp_path: Path,
) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    payload = {
        "direction": "outbound",
        "sender_address": "hello@kestrel.example.com",
        "recipient_address": "client@acme.example.org",
        "subject": "Welcome to Kestrel",
        "mta_sts_mode": "enforce",
        "body_text": "Hello from the branded email edge.",
        "metadata": {"campaign": "onboarding"},
    }
    headers_a = {
        "Authorization": f"Bearer {key_a}",
        "Idempotency-Key": "f26-k1",
    }

    created = client.post(ROUTE_PREFIX, json=payload, headers=headers_a)
    assert created.status_code == 201
    data = created.json()
    assert data["created"] is True
    assert data["event"]["type"] == (
        "com.kestrel.r38.r25_branded_email_edge_inbound_reply_pipe.v1"
    )
    item = data["item"]
    assert item["sla_met"] is True
    assert item["dkim_domain"] == "kestrel.example.com"
    assert item["status"] == "queued"
    item_id = item["id"]

    # Verify DKIM signature and reply token using HMAC-SHA256
    body_hash = item["payload"]["body_hash"]
    assert verify_dkim_signature(
        signing_secret=TEST_SIGNING_SECRET,
        signature=item["dkim_signature"],
        dkim_domain=item["dkim_domain"],
        sender_address=item["sender_address"],
        recipient_address=item["recipient_address"],
        subject=item["subject"],
        body_hash=body_hash,
    )
    assert not verify_dkim_signature(
        signing_secret=TEST_SIGNING_SECRET,
        signature=item["dkim_signature"],
        dkim_domain=item["dkim_domain"],
        sender_address=item["sender_address"],
        recipient_address=item["recipient_address"],
        subject="Tampered Subject",
        body_hash=body_hash,
    )
    assert verify_reply_token(
        signing_secret=TEST_SIGNING_SECRET,
        token=item["reply_token"],
        tenant_id="tenant-alpha",
        record_id=item_id,
        sender_address=item["sender_address"],
        recipient_address=item["recipient_address"],
    )
    assert not verify_reply_token(
        signing_secret=TEST_SIGNING_SECRET,
        token=item["reply_token"],
        tenant_id="tenant-beta",
        record_id=item_id,
        sender_address=item["sender_address"],
        recipient_address=item["recipient_address"],
    )

    # Idempotency replay returns 200
    replay = client.post(ROUTE_PREFIX, json=payload, headers=headers_a)
    assert replay.status_code == 200
    assert replay.json()["created"] is False

    # Idempotency key with different payload returns 409
    conflict = client.post(
        ROUTE_PREFIX,
        json={**payload, "subject": "Different Subject"},
        headers=headers_a,
    )
    assert conflict.status_code == 409

    # Invalid email returns 400
    bad_email = client.post(
        ALIAS_PREFIX,
        json={**payload, "recipient_address": "not-an-email"},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f26-bad-email",
        },
    )
    assert bad_email.status_code == 400
    assert bad_email.headers.get("cache-control") == "no-store"

    # Optimistic lock update succeeds then stale version returns 409
    updated = client.put(
        f"{ALIAS_PREFIX}/{item_id}",
        json={
            "expected_version": 1,
            "status": "delivered",
            "mta_sts_mode": "testing",
        },
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert updated.status_code == 200
    assert updated.json()["item"]["version"] == 2
    assert updated.json()["item"]["status"] == "delivered"

    stale = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={"expected_version": 1, "status": "archived"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert stale.status_code == 409

    # Cross-tenant read, update, and delete denied (403)
    headers_b = {"Authorization": f"Bearer {key_b}"}
    assert client.get(f"{ROUTE_PREFIX}/{item_id}", headers=headers_b).status_code == 403
    assert (
        client.put(
            f"{ROUTE_PREFIX}/{item_id}",
            json={"expected_version": 2, "status": "archived"},
            headers=headers_b,
        ).status_code
        == 403
    )
    assert (
        client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=headers_b).status_code == 403
    )

    # SSE stream endpoint
    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json={**payload, "direction": "inbound"},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f26-sse",
        },
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text

    # Delete + verify 404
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
