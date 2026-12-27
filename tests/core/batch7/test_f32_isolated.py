"""Isolated regression tests for R38-F32 (Batch 07)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch7.f32_plugin_runtime import verify_plugin_manifest
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch7_f32_routes import ROUTE_PREFIX as F32_PREFIX
from openjarvis.server.batch7_f32_routes import router as f32_router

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
    app.include_router(f32_router)
    return TestClient(app), key_a, key_b


def test_f32_sandboxed_plugin_manifest_and_guards(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F32_PREFIX).status_code == 401
    assert client.get(F32_PREFIX).headers.get("cache-control") == "no-store"

    payload = {
        "plugin_slug": "kestrel-markdown-lint",
        "plugin_version": "1.2.0",
        "hook_points": ["pre_ingest", "post_response"],
        "capabilities": ["read:context", "write:annotations"],
        "cold_start_ms": 8.4,
    }
    created = client.post(
        F32_PREFIX,
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f32-k1"},
    )
    assert created.status_code == 201
    item = created.json()["item"]
    assert item["sla_met"] is True
    assert verify_plugin_manifest(
        signing_secret=TEST_SIGNING_SECRET,
        tenant_id="tenant-alpha",
        plugin_slug="kestrel-markdown-lint",
        plugin_version="1.2.0",
        capabilities=item["capabilities"],
        signature=item["manifest_signature"],
    )
    item_id = item["id"]

    # Privileged capability rejected 400
    assert (
        client.post(
            F32_PREFIX,
            json={**payload, "capabilities": ["exec:root_shell"]},
            headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f32-bad"},
        ).status_code
        == 400
    )

    # Cross-tenant denied 403
    assert (
        client.get(
            f"{F32_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )

    # Optimistic lock 409
    assert (
        client.put(
            f"{F32_PREFIX}/{item_id}",
            json={"expected_version": 9, "status": "paused"},
            headers={"Authorization": f"Bearer {key_a}"},
        ).status_code
        == 409
    )
