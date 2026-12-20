"""Isolated regression tests for R38-F04 (Batch 01)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch1_f04_routes import (
    ROUTE_PREFIX as F04_PREFIX,
)
from openjarvis.server.batch1_f04_routes import (
    router as f04_router,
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
    app.include_router(f04_router)

    client = TestClient(app)
    return {
        "client": client,
        "alpha_admin": alpha_admin,
        "alpha_reader": alpha_reader,
        "beta_admin": beta_admin,
    }


def test_f04_budget_exhaustion_429_and_immutable_ledger(
    env: dict[str, Any],
) -> None:
    client: TestClient = env["client"]
    alpha_admin: str = env["alpha_admin"]

    r1 = client.post(
        F04_PREFIX,
        headers=_hdr(alpha_admin, "k-f04-1"),
        json={"budget_tokens": 1000, "initial_consume_tokens": 400},
    )
    assert r1.status_code == 201
    bid = r1.json()["item"]["id"]

    # Exceeding budget returns 429
    r_over = client.put(
        f"{F04_PREFIX}/{bid}",
        headers=_hdr(alpha_admin),
        json={"expected_version": 1, "consume_tokens": 700},
    )
    assert r_over.status_code == 429

    # Valid consumption appends to ledger
    r_ok = client.put(
        f"{F04_PREFIX}/{bid}",
        headers=_hdr(alpha_admin),
        json={"expected_version": 1, "consume_tokens": 300},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["item"]["consumed_tokens"] == 700

    # Delete preserves immutable ledger (never refunds tokens)
    r_del = client.delete(f"{F04_PREFIX}/{bid}", headers=_hdr(alpha_admin))
    assert r_del.status_code == 200
    assert r_del.json()["ledger_preserved"] is True

    r_ldg = client.get(f"{F04_PREFIX}/items/{bid}/ledger", headers=_hdr(alpha_admin))
    assert r_ldg.status_code == 200
    assert r_ldg.json()["ledger_consumed_tokens"] == 700
