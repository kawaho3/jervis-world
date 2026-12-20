"""Tests for R38-F53 (Batch Async Queue — 50% Cost Saver)."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch11.f53_batch_async_queue import (
    EVENT_TYPE_F53,
    FEATURE_ID,
    TABLE_NAME,
    BatchAsyncQueueStore,
    decrypt_batch_payload,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch11_f53_routes import (
    ALIAS_PREFIX,
    PRIMARY_PREFIX,
)
from openjarvis.server.batch11_f53_routes import (
    router as f53_router,
)

SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _build_env(tmp_path: Path) -> tuple[TestClient, dict[str, str]]:
    """Build isolated FastAPI test client and API keys for two tenants."""
    db_path = tmp_path / "f53_test.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(auth_repo, signing_secret=SIGNING_SECRET)
    store = BatchAsyncQueueStore(db_path=db_path, signing_secret=SIGNING_SECRET)

    app = FastAPI()
    app.state.platform_auth_repo = auth_repo
    app.state.platform_auth_guard = guard
    app.state.batch11_f53_store = store
    app.include_router(f53_router)

    keys = {
        "t1_reader": auth_repo.create_api_key(
            tenant_id="tenant-alpha",
            actor_id="reader-a",
            roles=("reader",),
        ),
        "t1_writer": auth_repo.create_api_key(
            tenant_id="tenant-alpha",
            actor_id="writer-a",
            roles=("writer",),
        ),
        "t1_admin": auth_repo.create_api_key(
            tenant_id="tenant-alpha",
            actor_id="admin-a",
            roles=("admin",),
        ),
        "t2_admin": auth_repo.create_api_key(
            tenant_id="tenant-beta",
            actor_id="admin-b",
            roles=("admin",),
        ),
    }
    return TestClient(app), keys


def _headers(api_key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {api_key}"}


def test_health_on_both_prefixes(tmp_path: Path) -> None:
    client, _ = _build_env(tmp_path)
    for prefix in (PRIMARY_PREFIX, ALIAS_PREFIX):
        resp = client.get(f"{prefix}/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["feature_id"] == FEATURE_ID
        assert body["table"] == TABLE_NAME
        assert body["event_type"] == EVENT_TYPE_F53


def test_auth_required_and_spoofed_headers_ignored(tmp_path: Path) -> None:
    client, keys = _build_env(tmp_path)
    resp = client.get(
        f"{PRIMARY_PREFIX}/items",
        headers={"x-tenant-id": "tenant-alpha", "x-actor-id": "spoof"},
    )
    assert resp.status_code == 401
    assert resp.headers.get("cache-control") == "no-store"

    # Reader cannot write.
    deny_write = client.post(
        PRIMARY_PREFIX,
        headers=_headers(keys["t1_reader"]),
        json={
            "provider": "openai_batch",
            "urgency": "normal",
            "sla_minutes": 60,
            "sync_cost_usd": 10.0,
            "payload": {"prompt": "hello"},
        },
    )
    assert deny_write.status_code == 403
    assert deny_write.headers.get("cache-control") == "no-store"


def test_batch_discount_and_aesgcm_encryption(tmp_path: Path) -> None:
    client, keys = _build_env(tmp_path)
    secret_text = "ULTRA_SENSITIVE_BATCH_PROMPT_998877"

    for provider in ("openai_batch", "azure_batch", "vllm_batch"):
        resp = client.post(
            f"{PRIMARY_PREFIX}/execute",
            headers={
                **_headers(keys["t1_writer"]),
                "Idempotency-Key": f"idem-{provider}",
            },
            json={
                "provider": provider,
                "urgency": "normal",
                "sla_minutes": 45,
                "sync_cost_usd": 12.345678,
                "payload": {"prompt": secret_text},
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        item = data["item"]
        assert data["idempotent_replay"] is False
        assert item["auto_promoted_sync"] is False
        assert item["savings_pct"] == 50.0
        assert item["effective_cost_usd"] == round(12.345678 * 0.5, 6)
        assert item["status"] == "queued_batch"
        assert data["event"]["type"] == EVENT_TYPE_F53

        # Zero plaintext leaked in stored encrypted_payload_b64 or metadata.
        enc_b64 = item["encrypted_payload_b64"]
        assert secret_text not in enc_b64
        raw_blob = base64.b64decode(enc_b64)
        assert secret_text.encode("utf-8") not in raw_blob
        assert secret_text not in json.dumps(item["payload_metadata"])

        # Round-trip decrypt matches exact plaintext JSON.
        decrypted = decrypt_batch_payload(
            enc_b64,
            tenant_id="tenant-alpha",
            signing_secret=SIGNING_SECRET,
        )
        assert json.loads(decrypted.decode("utf-8")) == {"prompt": secret_text}

        # Wrong tenant fails GCM tag verification.
        with pytest.raises(Exception):
            decrypt_batch_payload(
                enc_b64,
                tenant_id="tenant-beta",
                signing_secret=SIGNING_SECRET,
            )


def test_auto_promote_sync_on_immediate_or_short_sla(tmp_path: Path) -> None:
    client, keys = _build_env(tmp_path)

    r_imm = client.post(
        ALIAS_PREFIX,
        headers=_headers(keys["t1_writer"]),
        json={
            "provider": "openai_batch",
            "urgency": "immediate",
            "sla_minutes": 120,
            "sync_cost_usd": 8.0,
            "payload": {"job": "urgent"},
        },
    )
    assert r_imm.status_code == 200
    imm = r_imm.json()["item"]
    assert imm["auto_promoted_sync"] is True
    assert imm["savings_pct"] == 0.0
    assert imm["effective_cost_usd"] == 8.0
    assert imm["status"] == "promoted_sync"

    r_sla = client.post(
        f"{ALIAS_PREFIX}/execute",
        headers=_headers(keys["t1_writer"]),
        json={
            "provider": "vllm_batch",
            "urgency": "normal",
            "sla_minutes": 29,
            "sync_cost_usd": 6.5,
            "payload": {"job": "tight-sla"},
        },
    )
    assert r_sla.status_code == 200
    sla_item = r_sla.json()["item"]
    assert sla_item["auto_promoted_sync"] is True
    assert sla_item["savings_pct"] == 0.0
    assert sla_item["effective_cost_usd"] == 6.5
    assert sla_item["status"] == "promoted_sync"


def test_crud_idempotency_tenant_isolation_and_sse(tmp_path: Path) -> None:
    client, keys = _build_env(tmp_path)

    # Idempotency replay returns same job ID.
    hdrs = {**_headers(keys["t1_writer"]), "Idempotency-Key": "replay-key-1"}
    body = {
        "provider": "azure_batch",
        "urgency": "low",
        "sla_minutes": 60,
        "sync_cost_usd": 4.0,
        "payload": {"batch": [1, 2, 3]},
    }
    first = client.post(PRIMARY_PREFIX, headers=hdrs, json=body).json()
    second = client.post(PRIMARY_PREFIX, headers=hdrs, json=body).json()
    assert first["idempotent_replay"] is False
    assert second["idempotent_replay"] is True
    assert first["item"]["id"] == second["item"]["id"]
    job_id = first["item"]["id"]

    # Cross-tenant read denied even for tenant-beta admin with spoofed header.
    idor = client.get(
        f"{PRIMARY_PREFIX}/items/{job_id}",
        headers={**_headers(keys["t2_admin"]), "x-tenant-id": "tenant-alpha"},
    )
    assert idor.status_code == 403
    assert idor.headers.get("cache-control") == "no-store"

    # Update SLA below 30 promotes job to sync and increments version.
    upd = client.put(
        f"{ALIAS_PREFIX}/{job_id}",
        headers=_headers(keys["t1_writer"]),
        json={"sla_minutes": 15, "expected_version": 1},
    )
    assert upd.status_code == 200
    upd_item = upd.json()["item"]
    assert upd_item["version"] == 2
    assert upd_item["auto_promoted_sync"] is True
    assert upd_item["savings_pct"] == 0.0
    assert upd_item["status"] == "promoted_sync"

    # Stale expected_version returns 409.
    conflict = client.put(
        f"{PRIMARY_PREFIX}/{job_id}",
        headers=_headers(keys["t1_writer"]),
        json={"sla_minutes": 90, "expected_version": 1},
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"

    # SSE stream endpoint returns accepted, cloudevent, and done frames.
    sse = client.post(
        f"{PRIMARY_PREFIX}/stream",
        headers=_headers(keys["t1_writer"]),
        json={
            "provider": "openai_batch",
            "urgency": "normal",
            "sla_minutes": 60,
            "sync_cost_usd": 20.0,
            "payload": {"stream": True},
        },
    )
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers.get("content-type", "")
    assert "event: accepted" in sse.text
    assert EVENT_TYPE_F53 in sse.text
    assert "event: done" in sse.text

    # Writer cannot delete; admin can.
    deny_del = client.delete(
        f"{PRIMARY_PREFIX}/{job_id}",
        headers=_headers(keys["t1_writer"]),
    )
    assert deny_del.status_code == 403
    assert deny_del.headers.get("cache-control") == "no-store"

    ok_del = client.delete(
        f"{ALIAS_PREFIX}/items/{job_id}",
        headers=_headers(keys["t1_admin"]),
    )
    assert ok_del.status_code == 200
    assert ok_del.json()["deleted"] is True

    missing = client.get(
        f"{PRIMARY_PREFIX}/{job_id}",
        headers=_headers(keys["t1_reader"]),
    )
    assert missing.status_code == 404
    assert missing.headers.get("cache-control") == "no-store"
