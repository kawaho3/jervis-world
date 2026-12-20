"""Isolated regression tests for R38-F79 (Batch 16)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch16_f79_routes import (
    ROUTE_PREFIX as F79_PREFIX,
)
from openjarvis.server.batch16_f79_routes import (
    router as f79_router,
)

_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_client(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch16_f79_f80.sqlite")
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
    app.include_router(f79_router)
    return TestClient(app), key_a, key_b


def test_f79_openweight_licensing_audit_and_quarantine(tmp_path: Path) -> None:
    client, key_a, key_b = _make_client(tmp_path)
    unauth = client.get(F79_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}

    # Commercial-safe Apache-2.0 model approved
    approved_payload = {
        "model_name": "Qwen3-30B-A3B",
        "weight_license": "Apache-2.0",
        "hardware_combo": "balanced_2x_l40s",
        "vram_gb": 36.0,
        "blended_cost_per_1m_usd": 0.08,
    }
    res = client.post(
        F79_PREFIX,
        json=approved_payload,
        headers={**headers_a, "Idempotency-Key": "f79-1"},
    )
    assert res.status_code == 201
    item = res.json()["item"]
    assert item["commercial_safe"] is True
    assert item["quarantined_trap"] is False
    assert item["economics_sla_met"] is True
    assert item["status"] == "approved"

    # Quarantined trap model (Llama 4) -> hard-quarantined
    trap = client.post(
        F79_PREFIX,
        json={
            "model_name": "Llama 4 Multimodal",
            "weight_license": "Apache-2.0",
            "hardware_combo": "enterprise_h100_h200",
            "vram_gb": 160.0,
            "blended_cost_per_1m_usd": 0.10,
        },
        headers={**headers_a, "Idempotency-Key": "f79-trap"},
    )
    assert trap.status_code == 201
    assert trap.json()["item"]["quarantined_trap"] is True
    assert trap.json()["item"]["status"] == "quarantined"

    # Idempotency replay 200, conflict 409, cross-tenant 404, optimistic lock, delete
    assert (
        client.post(
            F79_PREFIX,
            json=approved_payload,
            headers={**headers_a, "Idempotency-Key": "f79-1"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            F79_PREFIX,
            json={**approved_payload, "vram_gb": 40.0},
            headers={**headers_a, "Idempotency-Key": "f79-1"},
        ).status_code
        == 409
    )
    rec_id = item["id"]
    assert client.get(f"{F79_PREFIX}/{rec_id}", headers=headers_b).status_code == 404
    assert (
        client.patch(
            f"{F79_PREFIX}/{rec_id}",
            json={"expected_version": 1, "status": "deprecated"},
            headers=headers_a,
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"{F79_PREFIX}/{rec_id}",
            json={"expected_version": 1, "status": "approved"},
            headers=headers_a,
        ).status_code
        == 409
    )
    assert client.delete(f"{F79_PREFIX}/{rec_id}", headers=headers_a).status_code == 200
