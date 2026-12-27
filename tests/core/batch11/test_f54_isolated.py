"""Isolated regression tests for R38-F54 (Batch 11)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch11_f54_routes import ROUTE_PREFIX as F54_PREFIX
from openjarvis.server.batch11_f54_routes import router as f54_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch11_main.db")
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
    app.include_router(f54_router)
    return TestClient(app), key_a, key_b


def test_f54_prompt_registry_compaction_and_rollback(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F54_PREFIX).status_code == 401
    assert client.get(F54_PREFIX).headers.get("cache-control") == "no-store"

    v1 = client.post(
        F54_PREFIX,
        json={
            "prompt_slug": "rag-answer",
            "semver": "1.0.0",
            "canary_tag": "stable",
            "template_body": "System:   answer   concisely.\n\n\n\nUser: {{q}}",
            "compact": True,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f54-v1"},
    )
    assert v1.status_code == 201
    v1_item = v1.json()["item"]
    assert v1_item["token_savings_pct"] > 0.0

    v2 = client.post(
        F54_PREFIX,
        json={
            "prompt_slug": "rag-answer",
            "semver": "1.1.0",
            "canary_tag": "canary-5pct",
            "template_body": "System: experimental prompt {{q}}",
            "previous_version_id": v1_item["id"],
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f54-v2"},
    )
    assert v2.status_code == 201
    v2_id = v2.json()["item"]["id"]

    assert (
        client.post(
            f"{F54_PREFIX}/{v2_id}/rollback",
            json={"target_version_id": v1_item["id"]},
            headers={"Authorization": f"Bearer {key_b}"},
        ).status_code
        == 403
    )

    rb = client.post(
        f"{F54_PREFIX}/{v2_id}/rollback",
        json={"target_version_id": v1_item["id"]},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert rb.status_code == 200
    assert rb.json()["active_item"]["id"] == v1_item["id"]
    assert rb.json()["active_item"]["status"] == "active"
