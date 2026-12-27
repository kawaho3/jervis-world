"""Isolated regression tests for R38-F37 (Batch 08)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch8.f37_federation_links import verify_federation_handshake
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch8_f37_routes import ROUTE_PREFIX as F37_PREFIX
from openjarvis.server.batch8_f37_routes import router as f37_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch08_main.db")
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
    app.include_router(f37_router)
    return TestClient(app), key_a, key_b


def test_f37_federation_handshake_and_guards(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F37_PREFIX).status_code == 401
    assert client.get(F37_PREFIX).headers.get("cache-control") == "no-store"

    payload = {
        "partner_org_id": "partner-acme-corp",
        "offered_capabilities": ["dataset:read", "mcp:tool_catalog"],
        "partner_capabilities": ["mcp:tool_catalog", "cloudevents:relay"],
        "negotiation_ms": 18.5,
    }
    created = client.post(
        F37_PREFIX,
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f37-k1"},
    )
    assert created.status_code == 201
    item = created.json()["item"]
    assert item["negotiated_capabilities"] == ["mcp:tool_catalog"]
    assert item["sla_met"] is True
    assert verify_federation_handshake(
        signing_secret=TEST_SIGNING_SECRET,
        tenant_id="tenant-alpha",
        partner_org_id="partner-acme-corp",
        negotiated=item["negotiated_capabilities"],
        signature=item["handshake_signature"],
    )
    item_id = item["id"]

    # Zero overlapping capabilities rejected 400
    assert (
        client.post(
            F37_PREFIX,
            json={**payload, "partner_capabilities": ["cloudevents:relay"]},
            headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f37-no"},
        ).status_code
        == 400
    )

    # Cross-tenant denied 403
    assert (
        client.get(
            f"{F37_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )

    # Optimistic lock 409
    assert (
        client.put(
            f"{F37_PREFIX}/{item_id}",
            json={"expected_version": 9, "status": "suspended"},
            headers={"Authorization": f"Bearer {key_a}"},
        ).status_code
        == 409
    )
