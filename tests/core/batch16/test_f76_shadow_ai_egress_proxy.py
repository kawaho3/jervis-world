"""Regression tests for Batch 16 R38-F76 Shadow-AI Discovery & Egress Proxy."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch16.f76_shadow_ai_egress_proxy import EVENT_TYPE_F76
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch16_f76_routes import (
    ALIAS_PREFIX as F76_ALIAS,
)
from openjarvis.server.batch16_f76_routes import (
    ROUTE_PREFIX as F76_PREFIX,
)
from openjarvis.server.batch16_f76_routes import (
    router as f76_router,
)

_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_client(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch16_f76.sqlite")
    auth_repo = SQLiteAuthRepository(db_path)
    key_a = auth_repo.create_api_key(
        tenant_id="tenant_a", actor_id="actor_a", roles=["admin"]
    )
    key_b = auth_repo.create_api_key(
        tenant_id="tenant_b", actor_id="actor_b", roles=["admin"]
    )
    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = PlatformAuthGuard(auth_repo, signing_secret=_SECRET)
    app.include_router(f76_router)
    return TestClient(app), key_a, key_b


def test_f76_health_and_unauthenticated_401(tmp_path: Path) -> None:
    client, _, _ = _make_client(tmp_path)

    for prefix in (F76_PREFIX, F76_ALIAS):
        health = client.get(f"{prefix}/health")
        assert health.status_code == 200
        body = health.json()
        assert body["status"] == "ok"
        assert body["feature"] == "R38-F76"
        assert body["saas_ai_logging_enforced"] is True

    unauth = client.get(F76_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    # Spoofable tenant headers must never bypass auth
    spoofed = client.get(F76_PREFIX, headers={"X-Tenant-Id": "tenant_a"})
    assert spoofed.status_code == 401
    assert spoofed.headers.get("cache-control") == "no-store"


def test_f76_idempotency_dlp_block_and_bypass(tmp_path: Path) -> None:
    client, key_a, key_b = _make_client(tmp_path)
    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}

    # Missing Idempotency-Key -> 400
    base_payload = {
        "target_domain": "api.openai.com",
        "sni_hostname": "api.openai.com",
        "tls_inspect_mode": "inspect",
        "payload_sample": "Summarize the public release notes.",
        "intent_category": "summarization",
    }
    missing = client.post(F76_PREFIX, json=base_payload, headers=headers_a)
    assert missing.status_code == 400

    # Normal create -> 201 logged
    res = client.post(
        F76_PREFIX,
        json=base_payload,
        headers={**headers_a, "Idempotency-Key": "f76-1"},
    )
    assert res.status_code == 201
    data = res.json()
    item = data["item"]
    assert data["created"] is True
    assert data["event"]["type"] == EVENT_TYPE_F76
    assert item["saas_ai_logged"] is True
    assert item["approved_bypass"] is False
    assert item["status"] == "logged"
    assert item["dlp_risk_score"] < 70.0
    assert len(item["payload_hash"]) == 64
    assert len(item["audit_checksum"]) == 64

    # Idempotent replay -> 200
    replay = client.post(
        F76_PREFIX,
        json=base_payload,
        headers={**headers_a, "Idempotency-Key": "f76-1"},
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item["id"]

    # Idempotency conflict -> 409
    conflict = client.post(
        F76_PREFIX,
        json={**base_payload, "intent_category": "code_generation"},
        headers={**headers_a, "Idempotency-Key": "f76-1"},
    )
    assert conflict.status_code == 409

    # High-risk DLP payload -> blocked
    blocked = client.post(
        F76_PREFIX,
        json={
            "target_domain": "chat.example-ai.dev",
            "sni_hostname": "chat.example-ai.dev",
            "tls_inspect_mode": "inspect",
            "payload_sample": (
                "api_key=sk-1234567890abcdef ssn 123-45-6789 proprietary trade secret"
            ),
            "intent_category": "data_exfiltration",
        },
        headers={**headers_a, "Idempotency-Key": "f76-dlp"},
    )
    assert blocked.status_code == 201
    blocked_item = blocked.json()["item"]
    assert blocked_item["dlp_risk_score"] >= 70.0
    assert blocked_item["status"] == "blocked"
    assert blocked_item["saas_ai_logged"] is True

    # TLS approved_bypass without ticket -> 400
    bypass_no_ticket = client.post(
        F76_PREFIX,
        json={
            "target_domain": "ai.partner.example",
            "sni_hostname": "ai.partner.example",
            "tls_inspect_mode": "approved_bypass",
        },
        headers={**headers_a, "Idempotency-Key": "f76-bypass-bad"},
    )
    assert bypass_no_ticket.status_code == 400

    # TLS approved_bypass with ticket -> 201 bypassed
    bypass_ok = client.post(
        F76_ALIAS,
        json={
            "target_domain": "ai.partner.example",
            "sni_hostname": "ai.partner.example",
            "tls_inspect_mode": "approved_bypass",
            "approved_bypass_ticket": "SEC-4821",
            "payload_sample": "api_key=sk-1234567890abcdef ssn 123-45-6789",
        },
        headers={**headers_a, "Idempotency-Key": "f76-bypass-ok"},
    )
    assert bypass_ok.status_code == 201
    bypass_item = bypass_ok.json()["item"]
    assert bypass_item["approved_bypass"] is True
    assert bypass_item["status"] == "bypassed"
    assert bypass_item["saas_ai_logged"] is True

    # Tenant isolation -> 404 across tenants
    rec_id = item["id"]
    assert client.get(f"{F76_PREFIX}/{rec_id}", headers=headers_b).status_code == 404
    assert (
        client.patch(
            f"{F76_PREFIX}/{rec_id}",
            json={"expected_version": 1, "status": "archived"},
            headers=headers_b,
        ).status_code
        == 404
    )
    assert client.delete(f"{F76_PREFIX}/{rec_id}", headers=headers_b).status_code == 404


def test_f76_optimistic_locking_delete_and_sse_stream(tmp_path: Path) -> None:
    client, key_a, _ = _make_client(tmp_path)
    headers_a = {"Authorization": f"Bearer {key_a}"}

    created = client.post(
        F76_PREFIX,
        json={
            "target_domain": "claude.ai",
            "sni_hostname": "claude.ai",
            "tls_inspect_mode": "inspect",
            "payload_sample": "Draft a weekly status update.",
        },
        headers={**headers_a, "Idempotency-Key": "f76-lock"},
    )
    assert created.status_code == 201
    rec_id = created.json()["item"]["id"]

    # Optimistic locking update: v1 -> v2
    updated = client.patch(
        f"{F76_PREFIX}/{rec_id}",
        json={"expected_version": 1, "status": "archived"},
        headers=headers_a,
    )
    assert updated.status_code == 200
    assert updated.json()["item"]["version"] == 2
    assert updated.json()["item"]["status"] == "archived"

    # Stale expected_version -> 409
    stale = client.patch(
        f"{F76_PREFIX}/{rec_id}",
        json={"expected_version": 1, "status": "logged"},
        headers=headers_a,
    )
    assert stale.status_code == 409

    # SSE stream
    sse = client.get(f"{F76_PREFIX}/stream", headers=headers_a)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers.get("content-type", "")
    assert "event: started" in sse.text
    assert "event: record" in sse.text
    assert rec_id in sse.text
    assert "event: completed" in sse.text

    # Delete
    deleted = client.delete(f"{F76_PREFIX}/{rec_id}", headers=headers_a)
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "id": rec_id}
    assert client.get(f"{F76_PREFIX}/{rec_id}", headers=headers_a).status_code == 404
