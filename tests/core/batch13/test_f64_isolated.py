"""Isolated regression tests for R38-F64 (Batch 13)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch13_f64_routes import (
    ROUTE_PREFIX as F64_PREFIX,
)
from openjarvis.server.batch13_f64_routes import (
    router as f64_router,
)

_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_client(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch13_f64_f65.sqlite")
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
    app.include_router(f64_router)
    return TestClient(app), key_a, key_b


def test_f64_chargeback_immutable_ledger_and_anomaly(tmp_path: Path) -> None:
    client, key_a, key_b = _make_client(tmp_path)
    unauth = client.get(F64_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}

    # Invalid stripe_customer_id -> 400
    bad = client.post(
        F64_PREFIX,
        json={
            "repo_slug": "r07-telemetry",
            "stripe_customer_id": "invalid_id",
            "input_tokens": 1000,
            "output_tokens": 500,
        },
        headers={**headers_a, "Idempotency-Key": "f64-bad"},
    )
    assert bad.status_code == 400

    # Normal metered chargeback + late stream idempotent flush
    payload = {
        "repo_slug": "r07-telemetry",
        "stripe_customer_id": "cus_enterprise_01",
        "input_tokens": 500_000,
        "output_tokens": 500_000,
        "unit_cost_per_1k_usd": 0.01,
        "baseline_hourly_usd": 50.0,
        "late_stream_flush": True,
    }
    res = client.post(
        F64_PREFIX, json=payload, headers={**headers_a, "Idempotency-Key": "f64-1"}
    )
    assert res.status_code == 201
    item = res.json()["item"]
    assert item["total_cost_usd"] == 10.0
    assert item["anomaly_alert"] is False
    assert item["status"] == "metered"

    # Idempotent replay -> 200; conflict -> 409
    assert (
        client.post(
            F64_PREFIX, json=payload, headers={**headers_a, "Idempotency-Key": "f64-1"}
        ).status_code
        == 200
    )
    assert (
        client.post(
            F64_PREFIX,
            json={**payload, "input_tokens": 999},
            headers={**headers_a, "Idempotency-Key": "f64-1"},
        ).status_code
        == 409
    )

    # Spend spike -> anomaly_flagged
    spike = client.post(
        F64_PREFIX,
        json={**payload, "input_tokens": 20_000_000, "baseline_hourly_usd": 50.0},
        headers={**headers_a, "Idempotency-Key": "f64-spike"},
    )
    assert spike.status_code == 201
    assert spike.json()["item"]["anomaly_alert"] is True
    assert spike.json()["item"]["status"] == "anomaly_flagged"

    # Cross-tenant isolation -> 404
    rec_id = item["id"]
    assert client.get(f"{F64_PREFIX}/{rec_id}", headers=headers_b).status_code == 404

    # Optimistic locking
    assert (
        client.patch(
            f"{F64_PREFIX}/{rec_id}",
            json={"expected_version": 1, "status": "invoiced"},
            headers=headers_a,
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"{F64_PREFIX}/{rec_id}",
            json={"expected_version": 1, "status": "archived"},
            headers=headers_a,
        ).status_code
        == 409
    )

    # Delete meter record MUST NOT refund immutable ledger
    ledger_before = client.get(f"{F64_PREFIX}/ledger", headers=headers_a).json()
    assert client.delete(f"{F64_PREFIX}/{rec_id}", headers=headers_a).status_code == 200
    ledger_after = client.get(f"{F64_PREFIX}/ledger", headers=headers_a).json()
    assert (
        ledger_after["immutable_total_cost_usd"]
        == ledger_before["immutable_total_cost_usd"]
    )
