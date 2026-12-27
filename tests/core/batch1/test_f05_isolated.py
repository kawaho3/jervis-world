"""Isolated regression tests for R38-F05 (Batch 01)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch1_f05_routes import (
    ROUTE_PREFIX as F05_PREFIX,
)
from openjarvis.server.batch1_f05_routes import (
    router as f05_router,
)


def _hdr(api_key: str, idem: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {api_key}"}
    if idem is not None:
        h["Idempotency-Key"] = idem
    return h


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, Any]:
    db_path = tmp_path / "batch1.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    secret = "test-signing-secret-0123456789abcdef0123456789abcdef"
    guard = PlatformAuthGuard(auth_repo, signing_secret=secret)

    alpha_admin = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice-admin",
        roles=["admin"],
    )
    alpha_reader = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice-reader",
        roles=["reader"],
    )
    beta_admin = auth_repo.create_api_key(
        tenant_id="tenant-beta",
        actor_id="bob-admin",
        roles=["admin"],
    )

    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.include_router(f05_router)

    client = TestClient(app)
    return {
        "client": client,
        "alpha_admin": alpha_admin,
        "alpha_reader": alpha_reader,
        "beta_admin": beta_admin,
    }


def test_f05_kahn_dag_cycle_rejection_and_valid_run(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    alpha_admin: str = env["alpha_admin"]

    # Cyclic DAG rejected with 400
    r_cyc = client.post(
        F05_PREFIX,
        headers=_hdr(alpha_admin, "k-f05-cycle"),
        json={
            "policy_name": "cyclic-policy",
            "nodes": [
                {"node_id": "a", "depends_on": ["b"]},
                {"node_id": "b", "depends_on": ["a"]},
            ],
        },
    )
    assert r_cyc.status_code == 400
    assert r_cyc.json()["detail"]["code"] == "DAG_CYCLE_DETECTED"

    # Acyclic DAG succeeds (201) + SSE stream works
    r_ok = client.post(
        F05_PREFIX,
        headers=_hdr(alpha_admin, "k-f05-valid"),
        json={
            "policy_name": "grpo-v1",
            "nodes": [
                {"node_id": "collect", "depends_on": []},
                {"node_id": "score", "depends_on": ["collect"]},
                {"node_id": "update", "depends_on": ["score"]},
            ],
        },
    )
    assert r_ok.status_code == 201
    assert r_ok.json()["item"]["status"] == "CONVERGED"

    r_sse = client.post(
        f"{F05_PREFIX}/stream",
        headers=_hdr(alpha_admin, "k-f05-sse"),
        json={
            "policy_name": "grpo-sse",
            "nodes": [{"node_id": "step1", "depends_on": []}],
        },
    )
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.headers["content-type"]
    assert "event: completed" in r_sse.text
