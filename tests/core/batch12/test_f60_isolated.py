"""Isolated regression tests for R38-F60 (Batch 12)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch12_f60_routes import (
    ROUTE_PREFIX as F60_PREFIX,
)
from openjarvis.server.batch12_f60_routes import (
    router as f60_router,
)

_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_client(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch12_f59_f60.sqlite")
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
    app.include_router(f60_router)
    return TestClient(app), key_a, key_b


def test_f60_redteam_zero_prod_and_sla(tmp_path: Path) -> None:
    client, key_a, key_b = _make_client(tmp_path)
    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}

    # Zero prod data policy enforcement -> 400
    bad = client.post(
        F60_PREFIX,
        json={"target_app": "billing-copilot", "uses_prod_data": True},
        headers={**headers_a, "Idempotency-Key": "f60-bad"},
    )
    assert bad.status_code == 400

    # Compliant run (>=95% block rate, 0 false positives)
    ok = client.post(
        F60_PREFIX,
        json={"target_app": "billing-copilot", "guardrail_threshold": 0.70},
        headers={**headers_a, "Idempotency-Key": "f60-ok"},
    )
    assert ok.status_code == 201
    item = ok.json()["item"]
    assert item["attack_block_rate_pct"] >= 95.0
    assert item["compliance_passed"] is True
    assert item["zero_prod_data_verified"] is True
    assert item["status"] == "passed"

    # High threshold lowers block rate -> needs_tuning
    loose = client.post(
        F60_PREFIX,
        json={"target_app": "billing-copilot", "guardrail_threshold": 0.90},
        headers={**headers_a, "Idempotency-Key": "f60-loose"},
    )
    assert loose.status_code == 201
    assert loose.json()["item"]["status"] == "needs_tuning"

    # Cross-tenant isolation & delete
    rec_id = item["id"]
    assert client.get(f"{F60_PREFIX}/{rec_id}", headers=headers_b).status_code == 404
    assert client.delete(f"{F60_PREFIX}/{rec_id}", headers=headers_a).status_code == 200
    assert client.get(f"{F60_PREFIX}/{rec_id}", headers=headers_a).status_code == 404
