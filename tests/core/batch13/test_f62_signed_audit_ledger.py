"""Positive & negative integration tests for Batch 13 (R38-F62)."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch13.f62_signed_audit_ledger import (
    SignedAuditLedgerRepository,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch13_f62_routes import ROUTE_PREFIX as F62_PREFIX
from openjarvis.server.batch13_f62_routes import router as f62_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str, str]:
    db_path = str(tmp_path / "batch13_f62.db")
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(auth_repo, signing_secret=TEST_SIGNING_SECRET)
    key_a = auth_repo.create_api_key(
        tenant_id="tenant-alpha", actor_id="actor-a", roles=["admin"]
    )
    key_b = auth_repo.create_api_key(
        tenant_id="tenant-beta", actor_id="actor-b", roles=["admin"]
    )
    repo = SignedAuditLedgerRepository(db_path, signing_secret=TEST_SIGNING_SECRET)
    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.state.batch13_f62_repo = repo
    app.include_router(f62_router)
    return TestClient(app), key_a, key_b, db_path


def test_f62_unauth_and_invalid_framework(tmp_path: Path) -> None:
    client, key_a, _key_b, _db_path = _make_app(tmp_path)
    unauth = client.get(F62_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    bad_fw = client.post(
        F62_PREFIX,
        json={
            "trace_id": "trace-bad-1",
            "compliance_framework": "INVALID_FW",
            "prompt_text": "hello",
            "response_text": "world",
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f62-bad-1"},
    )
    assert bad_fw.status_code == 400
    assert bad_fw.headers.get("cache-control") == "no-store"


def test_f62_encryption_merkle_worm_idempotency_and_lifecycle(tmp_path: Path) -> None:
    client, key_a, key_b, db_path = _make_app(tmp_path)
    secret_prompt = "sensitive-prompt-ssn-123-45-6789"
    secret_response = "sensitive-response-diagnosis-xyz"
    req_body = {
        "trace_id": "trace-001",
        "compliance_framework": "EU_AI_ACT",
        "prompt_text": secret_prompt,
        "response_text": secret_response,
        "archive_to_worm": False,
    }

    created1 = client.post(
        F62_PREFIX,
        json=req_body,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f62-k1"},
    )
    assert created1.status_code == 201
    data1 = created1.json()
    assert data1["created"] is True
    item1 = data1["item"]
    assert item1["storage_tier"] == "hot_wal"
    assert item1["worm_locked"] is False
    assert item1["status"] == "verified"
    assert item1["prev_merkle_root"] == "0" * 64
    assert (
        item1["prompt_sha256"]
        == hashlib.sha256(secret_prompt.encode("utf-8")).hexdigest()
    )
    assert (
        item1["response_sha256"]
        == hashlib.sha256(secret_response.encode("utf-8")).hexdigest()
    )
    assert secret_prompt not in str(item1)
    assert secret_response not in str(item1)

    with sqlite3.connect(db_path) as conn:
        row_dump = str(
            conn.execute(
                "SELECT * FROM jervis_world_audit_ledger_f62 WHERE id = ?",
                (item1["id"],),
            ).fetchone()
        )
    assert secret_prompt not in row_dump
    assert secret_response not in row_dump

    # Idempotency replay returns 200.
    replay = client.post(
        F62_PREFIX,
        json=req_body,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f62-k1"},
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False

    # Idempotency conflict returns 409 for different payload.
    conflict_body = dict(req_body, compliance_framework="SOC2")
    conflict = client.post(
        F62_PREFIX,
        json=conflict_body,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f62-k1"},
    )
    assert conflict.status_code == 409

    # Create second entry archived to WORM S3, chaining Merkle root.
    worm_body = {
        "trace_id": "trace-002",
        "compliance_framework": "HIPAA",
        "prompt_text": "patient note alpha",
        "response_text": "archived summary beta",
        "archive_to_worm": True,
    }
    created2 = client.post(
        F62_PREFIX,
        json=worm_body,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f62-k2"},
    )
    assert created2.status_code == 201
    item2 = created2.json()["item"]
    assert item2["storage_tier"] == "worm_s3"
    assert item2["worm_locked"] is True
    assert item2["status"] == "worm_archived"
    assert item2["prev_merkle_root"] == item1["merkle_root_hash"]

    # Verify chained Merkle roots for tenant-alpha.
    verify = client.get(
        f"{F62_PREFIX}/verify",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert verify.status_code == 200
    vdata = verify.json()
    assert vdata["verified"] is True
    assert vdata["entries_checked"] == 2
    assert vdata["latest_merkle_root"] == item2["merkle_root_hash"]

    # WORM-locked entry rejects DELETE with 409.
    worm_del = client.delete(
        f"{F62_PREFIX}/{item2['id']}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert worm_del.status_code == 409

    # Cross-tenant isolation returns 404.
    assert (
        client.get(
            f"{F62_PREFIX}/{item1['id']}",
            headers={"Authorization": f"Bearer {key_b}"},
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"{F62_PREFIX}/{item1['id']}",
            json={"expected_version": 1, "status": "worm_archived"},
            headers={"Authorization": f"Bearer {key_b}"},
        ).status_code
        == 404
    )

    # Optimistic locking: stale version 409, valid version 200.
    stale = client.patch(
        f"{F62_PREFIX}/{item1['id']}",
        json={"expected_version": 9, "status": "verified"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert stale.status_code == 409

    patched = client.patch(
        f"{F62_PREFIX}/{item1['id']}",
        json={"expected_version": 1, "status": "verified"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert patched.status_code == 200
    assert patched.json()["item"]["version"] == 2

    # SSE stream endpoint.
    sse = client.post(
        f"{F62_PREFIX}/stream",
        json=req_body,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f62-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text

    # Delete non-WORM entry succeeds and subsequent GET returns 404.
    deleted = client.delete(
        f"{F62_PREFIX}/{item1['id']}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert (
        client.get(
            f"{F62_PREFIX}/{item1['id']}",
            headers={"Authorization": f"Bearer {key_a}"},
        ).status_code
        == 404
    )
