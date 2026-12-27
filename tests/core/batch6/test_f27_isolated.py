"""Isolated regression tests for R38-F27 (Batch 06)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch6_f27_routes import ROUTE_PREFIX as F27_PREFIX
from openjarvis.server.batch6_f27_routes import router as f27_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch06_main.db")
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
    app.include_router(f27_router)
    return TestClient(app), key_a, key_b


def test_f27_sso_scim_and_immutable_audit_ledger(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F27_PREFIX).status_code == 401
    assert client.get(F27_PREFIX).headers.get("cache-control") == "no-store"

    payload = {
        "idp_protocol": "oidc",
        "idp_issuer": "https://idp.example.com",
        "scim_group_id": "eng-platform",
        "member_subjects": ["alice", "bob"],
        "target_resource": "workspace:prod",
        "rebac_relation": "editor",
    }
    headers_a = {"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f27-k1"}
    created = client.post(F27_PREFIX, json=payload, headers=headers_a)
    assert created.status_code == 201
    item = created.json()["item"]
    assert len(item["rebac_tuples"]) == 2
    assert item["sla_met"] is True
    item_id = item["id"]

    # Non-HTTPS issuer rejected 400
    bad = client.post(
        F27_PREFIX,
        json={**payload, "idp_issuer": "http://insecure.example.com"},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f27-bad"},
    )
    assert bad.status_code == 400

    # Cross-tenant denied 403
    assert (
        client.get(
            f"{F27_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )

    # Delete SCIM sync — immutable audit ledger MUST retain create + delete hash chain
    assert (
        client.delete(
            f"{F27_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_a}"}
        ).status_code
        == 200
    )
    ledger = client.get(
        f"{F27_PREFIX}/audit-ledger", headers={"Authorization": f"Bearer {key_a}"}
    ).json()["entries"]
    assert len(ledger) == 2
    assert ledger[0]["action"] == "scim_group_synced"
    assert ledger[1]["action"] == "scim_group_deleted"
    assert ledger[1]["prev_hash"] == ledger[0]["entry_hash"]
