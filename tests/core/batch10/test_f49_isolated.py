"""Isolated regression tests for R38-F49 (Batch 10)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch10_f49_routes import ROUTE_PREFIX as F49_PREFIX
from openjarvis.server.batch10_f49_routes import router as f49_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch10_main.db")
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
    app.include_router(f49_router)
    return TestClient(app), key_a, key_b


def test_f49_finops_hard_cap_and_immutable_ledger(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F49_PREFIX).status_code == 401
    assert client.get(F49_PREFIX).headers.get("cache-control") == "no-store"

    bad = client.post(
        F49_PREFIX,
        json={
            "scope_tag": "team-ai",
            "soft_cap_usd": 50.0,
            "hard_cap_usd": 10.0,
            "token_limit": 10000,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f49-bad"},
    )
    assert bad.status_code == 400

    created = client.post(
        F49_PREFIX,
        json={
            "scope_tag": "team-ai",
            "soft_cap_usd": 5.0,
            "hard_cap_usd": 10.0,
            "token_limit": 5000,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f49-ok"},
    )
    assert created.status_code == 201
    policy_id = created.json()["item"]["id"]

    c1 = client.post(
        f"{F49_PREFIX}/charge",
        json={"scope_tag": "team-ai", "tokens_used": 2000, "cost_usd": 6.0},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert c1.status_code == 201
    assert c1.json()["spent_usd"] == 6.0

    c2 = client.post(
        f"{F49_PREFIX}/charge",
        json={"scope_tag": "team-ai", "tokens_used": 2000, "cost_usd": 6.0},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert c2.status_code == 429

    assert (
        client.delete(
            f"{F49_PREFIX}/{policy_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )

    deleted = client.delete(
        f"{F49_PREFIX}/{policy_id}", headers={"Authorization": f"Bearer {key_a}"}
    )
    assert deleted.status_code == 200
    assert deleted.json()["ledger_preserved"] is True

    ledger = client.get(
        f"{F49_PREFIX}/ledger/team-ai", headers={"Authorization": f"Bearer {key_a}"}
    )
    assert ledger.status_code == 200
    assert ledger.json()["spent_tokens"] == 2000
    assert ledger.json()["spent_usd"] == 6.0
