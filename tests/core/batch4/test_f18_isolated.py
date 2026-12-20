"""Isolated regression tests for R38-F18 (Batch 04)."""

from __future__ import annotations

import base64
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch4_f18_routes import ROUTE_PREFIX as F18_PREFIX
from openjarvis.server.batch4_f18_routes import router as f18_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch04_main.db")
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
    app.include_router(f18_router)
    return TestClient(app), key_a, key_b


def test_f18_e2ee_vault_lifecycle_and_nonce_guard(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F18_PREFIX).status_code == 401
    assert client.get(F18_PREFIX).headers.get("cache-control") == "no-store"

    nonce_1 = base64.b64encode(b"123456789012").decode("ascii")
    ct_1 = base64.b64encode(b"encrypted-payload-bytes").decode("ascii")
    tag_1 = base64.b64encode(b"0123456789abcdef").decode("ascii")

    payload = {
        "vault_id": "vault-prod-01",
        "key_id": "k_client_001",
        "cipher_algorithm": "AES-256-GCM",
        "nonce_b64": nonce_1,
        "ciphertext_b64": ct_1,
        "auth_tag_b64": tag_1,
        "rebac_relation": "owner",
    }
    headers_a = {"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f18-k1"}
    created = client.post(F18_PREFIX, json=payload, headers=headers_a)
    assert created.status_code == 201
    item_1 = created.json()["item"]
    assert item_1["prev_ledger_hash"] == "0" * 64
    item_id = item_1["id"]

    # Idempotent replay 200
    replay = client.post(F18_PREFIX, json=payload, headers=headers_a)
    assert replay.status_code == 200

    # Nonce reuse with a different Idempotency-Key returns 409
    reuse = client.post(
        F18_PREFIX,
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f18-k2"},
    )
    assert reuse.status_code == 409

    # Bad nonce length for AES-256-GCM returns 400
    bad_nonce = base64.b64encode(b"short12345").decode("ascii")
    bad = client.post(
        F18_PREFIX,
        json={**payload, "nonce_b64": bad_nonce},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f18-k3"},
    )
    assert bad.status_code == 400

    # Second envelope chains prev_ledger_hash to item_1.ledger_hash
    nonce_2 = base64.b64encode(b"abcdefghijkl").decode("ascii")
    second = client.post(
        F18_PREFIX,
        json={**payload, "nonce_b64": nonce_2},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f18-k4"},
    )
    assert second.status_code == 201
    assert second.json()["item"]["prev_ledger_hash"] == item_1["ledger_hash"]

    # Cross-tenant read denied
    assert (
        client.get(
            f"{F18_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )

    # Optimistic lock conflict 409
    assert (
        client.put(
            f"{F18_PREFIX}/{item_id}",
            json={"expected_version": 9, "status": "rotated"},
            headers={"Authorization": f"Bearer {key_a}"},
        ).status_code
        == 409
    )

    # Delete + 404
    assert (
        client.delete(
            f"{F18_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_a}"}
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"{F18_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_a}"}
        ).status_code
        == 404
    )
