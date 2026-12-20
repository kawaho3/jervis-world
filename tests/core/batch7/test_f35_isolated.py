"""Isolated regression tests for R38-F35 (Batch 07)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch7_f35_routes import ROUTE_PREFIX as F35_PREFIX
from openjarvis.server.batch7_f35_routes import router as f35_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch07_main.db")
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
    app.include_router(f35_router)
    return TestClient(app), key_a, key_b


def test_f35_autonomous_agent_dag_and_cycle_guard(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F35_PREFIX).status_code == 401

    payload = {
        "agent_domain": "incident-triage",
        "max_steps": 5,
        "spinup_ms": 380.0,
        "plan_nodes": [
            {"step_id": "s1", "action": "collect_logs", "depends_on": []},
            {"step_id": "s2", "action": "rank_root_cause", "depends_on": ["s1"]},
            {"step_id": "s3", "action": "draft_runbook", "depends_on": ["s2"]},
        ],
    }
    created = client.post(
        F35_PREFIX,
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f35-k1"},
    )
    assert created.status_code == 201
    item = created.json()["item"]
    assert item["execution_order"] == ["s1", "s2", "s3"]
    assert item["sla_met"] is True
    item_id = item["id"]

    # Cyclic plan rejected 400
    cyclic = {
        **payload,
        "plan_nodes": [
            {"step_id": "a", "action": "step_a", "depends_on": ["b"]},
            {"step_id": "b", "action": "step_b", "depends_on": ["a"]},
        ],
    }
    assert (
        client.post(
            F35_PREFIX,
            json=cyclic,
            headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f35-cyc"},
        ).status_code
        == 400
    )

    # Cross-tenant denied 403
    assert (
        client.get(
            f"{F35_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )

    # SSE stream
    sse = client.post(
        f"{F35_PREFIX}/stream",
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f35-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text
