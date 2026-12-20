"""Isolated regression tests for R38-F69 (Batch 14)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch14_f69_routes import (
    ROUTE_PREFIX as F69_PREFIX,
)
from openjarvis.server.batch14_f69_routes import (
    router as f69_router,
)

_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_client(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch14_f69_f70.sqlite")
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
    app.include_router(f69_router)
    return TestClient(app), key_a, key_b


def test_f69_swarm_loop_warning_and_hard_termination(tmp_path: Path) -> None:
    client, key_a, key_b = _make_client(tmp_path)
    unauth = client.get(F69_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}

    # Soft warning first (repeated_cycle_count == 1)
    warn_payload = {
        "trace_id": "tr_swarm_01",
        "agent_id": "planner_agent",
        "tool_name": "search_docs",
        "tool_args": {"q": "policy"},
        "current_depth": 4,
        "max_depth": 8,
        "steps_used": 10,
        "step_budget": 32,
        "repeated_cycle_count": 1,
    }
    warn = client.post(
        F69_PREFIX,
        json=warn_payload,
        headers={**headers_a, "Idempotency-Key": "f69-warn"},
    )
    assert warn.status_code == 201
    assert warn.headers.get("x-jarvis-loop-warning") == "cycle-approaching"
    assert warn.json()["item"]["status"] == "warning"
    assert warn.json()["item"]["terminated"] is False

    # Hard termination on repeated cycle >= 2
    stop = client.post(
        F69_PREFIX,
        json={**warn_payload, "repeated_cycle_count": 2},
        headers={**headers_a, "Idempotency-Key": "f69-stop"},
    )
    assert stop.status_code == 201
    assert stop.headers.get("x-jarvis-loop-warning") == "terminated"
    assert stop.json()["item"]["terminated"] is True
    assert stop.json()["item"]["status"] == "terminated"

    # Idempotency replay 200 & conflict 409
    assert (
        client.post(
            F69_PREFIX,
            json=warn_payload,
            headers={**headers_a, "Idempotency-Key": "f69-warn"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            F69_PREFIX,
            json={**warn_payload, "steps_used": 99},
            headers={**headers_a, "Idempotency-Key": "f69-warn"},
        ).status_code
        == 409
    )

    # Cross-tenant isolation, optimistic locking, delete
    rec_id = warn.json()["item"]["id"]
    assert client.get(f"{F69_PREFIX}/{rec_id}", headers=headers_b).status_code == 404
    assert (
        client.patch(
            f"{F69_PREFIX}/{rec_id}",
            json={"expected_version": 1, "status": "archived"},
            headers=headers_a,
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"{F69_PREFIX}/{rec_id}",
            json={"expected_version": 1, "status": "healthy"},
            headers=headers_a,
        ).status_code
        == 409
    )
    assert client.delete(f"{F69_PREFIX}/{rec_id}", headers=headers_a).status_code == 200
