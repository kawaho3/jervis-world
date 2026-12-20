"""Isolated regression tests for R38-F20 (Batch 04)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch4_f20_routes import ROUTE_PREFIX as F20_PREFIX
from openjarvis.server.batch4_f20_routes import router as f20_router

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
    app.include_router(f20_router)
    return TestClient(app), key_a, key_b


def test_f20_billing_immutable_ledger_delete_never_refunds(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F20_PREFIX).status_code == 401

    payload = {
        "plan_tier": "pro",
        "meter_name": "llm_tokens",
        "units_consumed": 502_500,
        "stripe_customer_ref": "cus_prod_abc123",
    }
    res = client.post(
        F20_PREFIX,
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f20-k1"},
    )
    assert res.status_code == 201
    item = res.json()["item"]
    assert item["entitlement_state"] == "OVERAGE_BILLABLE"
    assert item["overage_units"] == 2_500
    assert item["estimated_amount_cents"] == 450
    item_id = item["id"]

    # Free tier exceeding limit is HARD_CAPPED
    free_res = client.post(
        F20_PREFIX,
        json={**payload, "plan_tier": "free", "units_consumed": 15_000},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f20-free"},
    )
    assert free_res.status_code == 201
    assert free_res.json()["item"]["entitlement_state"] == "HARD_CAPPED"

    # Cross-tenant read denied
    assert (
        client.get(
            f"{F20_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )

    # Deleting the entitlement MUST NOT refund the immutable usage ledger
    ledger_before = client.get(
        f"{F20_PREFIX}/ledger", headers={"Authorization": f"Bearer {key_a}"}
    ).json()
    assert ledger_before["total_units"] == 517_500
    assert (
        client.delete(
            f"{F20_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_a}"}
        ).status_code
        == 200
    )
    ledger_after = client.get(
        f"{F20_PREFIX}/ledger", headers={"Authorization": f"Bearer {key_a}"}
    ).json()
    assert ledger_after["total_units"] == 517_500
    assert ledger_after["total_amount_cents"] == 450

    # SSE stream
    sse = client.post(
        f"{F20_PREFIX}/stream",
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f20-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text
