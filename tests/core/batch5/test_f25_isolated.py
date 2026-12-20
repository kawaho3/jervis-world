"""Isolated regression tests for R38-F25 (Batch 05)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch5_f25_routes import ROUTE_PREFIX as F25_PREFIX
from openjarvis.server.batch5_f25_routes import router as f25_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch05_main.db")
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
    app.include_router(f25_router)
    return TestClient(app), key_a, key_b


def test_f25_feature_flags_sticky_bucketing_and_rollout(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F25_PREFIX).status_code == 401

    payload = {
        "flag_key": "new_agent_planner",
        "subject_key": "user-42",
        "rollout_pct": 100.0,
        "variants": ["control", "treatment"],
    }
    res1 = client.post(
        F25_PREFIX,
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f25-k1"},
    )
    assert res1.status_code == 201
    item1 = res1.json()["item"]
    assert item1["assigned_variant"] == "treatment"
    assert item1["sla_met"] is True
    item_id = item1["id"]

    # Deterministic sticky bucketing: same subject gets exact same bucket_value
    res2 = client.post(
        F25_PREFIX,
        json={**payload, "rollout_pct": 0.0},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f25-k2"},
    )
    assert res2.status_code == 201
    assert res2.json()["item"]["bucket_value"] == item1["bucket_value"]
    assert res2.json()["item"]["assigned_variant"] == "control"

    # Invalid force_variant returns 400
    bad = client.post(
        F25_PREFIX,
        json={**payload, "force_variant": "nonexistent"},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f25-k3"},
    )
    assert bad.status_code == 400

    # Cross-tenant read denied
    assert (
        client.get(
            f"{F25_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )

    # SSE stream
    sse = client.post(
        f"{F25_PREFIX}/stream",
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f25-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text
