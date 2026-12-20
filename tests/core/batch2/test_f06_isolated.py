"""Isolated regression tests for R38-F06 (Batch 02)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch2_f06_routes import (
    ROUTE_PREFIX as F06_PREFIX,
)
from openjarvis.server.batch2_f06_routes import (
    router as f06_router,
)


def _hdr(api_key: str, idem: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {api_key}"}
    if idem is not None:
        h["Idempotency-Key"] = idem
    return h


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, Any]:
    db_path = tmp_path / "batch2.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(
        auth_repo,
        signing_secret="test-signing-secret-0123456789abcdef0123456789abcdef",
    )
    alpha_admin = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice",
        roles=["admin"],
    )
    beta_writer = auth_repo.create_api_key(
        tenant_id="tenant-beta",
        actor_id="bob",
        roles=["writer"],
    )

    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.include_router(f06_router)
    return {
        "client": TestClient(app),
        "alpha_admin": alpha_admin,
        "beta_writer": beta_writer,
    }


def test_f06_local_first_cloud_burst_idempotency_and_isolation(
    env: dict[str, Any],
) -> None:
    client: TestClient = env["client"]
    alpha: str = env["alpha_admin"]
    beta: str = env["beta_writer"]

    # Unauthenticated rejected (401 + no-store)
    r_unauth = client.get(F06_PREFIX)
    assert r_unauth.status_code == 401
    assert r_unauth.headers.get("cache-control") == "no-store"

    # High queue depth bursts to cloud
    r_burst = client.post(
        F06_PREFIX,
        headers=_hdr(alpha, "k-f06-burst"),
        json={
            "workload_type": "chat",
            "queue_depth": 40,
            "max_queue_threshold": 10,
            "allow_cloud_burst": True,
            "estimated_tokens": 2000,
        },
    )
    assert r_burst.status_code == 201
    item = r_burst.json()["item"]
    assert item["target_tier"] == "cloud-burst"
    assert item["estimated_cost_usd"] > 0

    # Idempotent replay (200) and conflict (409)
    r_rep = client.post(
        F06_PREFIX,
        headers=_hdr(alpha, "k-f06-burst"),
        json={
            "workload_type": "chat",
            "queue_depth": 40,
            "max_queue_threshold": 10,
            "allow_cloud_burst": True,
            "estimated_tokens": 2000,
        },
    )
    assert r_rep.status_code == 200
    r_conf = client.post(
        F06_PREFIX,
        headers=_hdr(alpha, "k-f06-burst"),
        json={"workload_type": "embedding", "queue_depth": 1},
    )
    assert r_conf.status_code == 409

    # Optimistic lock conflict & valid update
    item_id = item["id"]
    assert (
        client.put(
            f"{F06_PREFIX}/{item_id}",
            headers=_hdr(alpha),
            json={"expected_version": 9, "status": "COMPLETED"},
        ).status_code
        == 409
    )
    assert (
        client.put(
            f"{F06_PREFIX}/{item_id}",
            headers=_hdr(alpha),
            json={"expected_version": 1, "status": "COMPLETED"},
        ).status_code
        == 200
    )

    # Cross-tenant isolation (403) + delete (200 -> 404)
    assert client.get(f"{F06_PREFIX}/{item_id}", headers=_hdr(beta)).status_code == 403
    assert (
        client.delete(f"{F06_PREFIX}/{item_id}", headers=_hdr(alpha)).status_code == 200
    )
    assert client.get(f"{F06_PREFIX}/{item_id}", headers=_hdr(alpha)).status_code == 404
