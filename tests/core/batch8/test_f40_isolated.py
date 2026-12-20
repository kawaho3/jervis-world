"""Isolated regression tests for R38-F40 (Batch 08)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch8_f40_routes import ROUTE_PREFIX as F40_PREFIX
from openjarvis.server.batch8_f40_routes import router as f40_router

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
    app.include_router(f40_router)
    return TestClient(app), key_a, key_b


def test_f40_platform_integration_and_standalone_fallback(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F40_PREFIX).status_code == 401

    payload = {
        "platform_id": "P3_KESTREL_AGENTIC_OS",
        "participating_repos": ["R03", "R08", "R11", "R15", "R38", "R40"],
        "zed_token": "zed_v1_9f8e7d6c5b4a",
        "event_hop_ms": 11.2,
        "fallback_latency_ms": 145.0,
        "standalone_verified": True,
    }
    created = client.post(
        F40_PREFIX,
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f40-k1"},
    )
    assert created.status_code == 201
    item = created.json()["item"]
    assert item["binding_status"] == "bound"
    assert item["sla_met"] is True
    item_id = item["id"]

    # Missing canonical owner R38 rejected 400
    assert (
        client.post(
            F40_PREFIX,
            json={**payload, "participating_repos": ["R03", "R11"]},
            headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f40-bad"},
        ).status_code
        == 400
    )

    # Cross-tenant denied 403
    assert (
        client.get(
            f"{F40_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )

    # SSE stream
    sse = client.post(
        f"{F40_PREFIX}/stream",
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f40-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text
