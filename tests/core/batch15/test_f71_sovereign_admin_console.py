"""Comprehensive pytest suite for Batch 15 (R38-F71 Sovereign Admin Console)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch15_f71_routes import ALIAS_PREFIX, ROUTE_PREFIX, router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch15_f71.db")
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
    app.include_router(router)
    return TestClient(app), key_a, key_b


def test_f71_health_and_auth_enforcement(tmp_path: Path) -> None:
    client, _key_a, _key_b = _make_app(tmp_path)

    health = client.get(f"{ROUTE_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F71"

    unauth = client.get(ROUTE_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    spoofed = client.get(
        ROUTE_PREFIX,
        headers={"x-tenant-id": "tenant-alpha", "x-actor-id": "actor-a"},
    )
    assert spoofed.status_code == 401
    assert spoofed.headers.get("cache-control") == "no-store"

    alias_unauth = client.get(ALIAS_PREFIX)
    assert alias_unauth.status_code == 401
    assert alias_unauth.headers.get("cache-control") == "no-store"


def test_f71_oidc_rbac_validation_and_low_latency_config(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)

    rejected = client.post(
        ROUTE_PREFIX,
        json={
            "workspace_slug": "sovereign-prod",
            "active_panels": ["keys", "finops", "dlp"],
            "oidc_rbac_enforced": False,
            "dashboard_load_ms": 42.0,
            "log_row_count": 5000,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f71-rbac-bad-1",
        },
    )
    assert rejected.status_code == 400
    assert rejected.headers.get("cache-control") == "no-store"
    assert "OIDC+R22 RBAC must be enforced" in rejected.json()["detail"]["message"]

    bad_panel = client.post(
        ROUTE_PREFIX,
        json={
            "workspace_slug": "sovereign-prod",
            "active_panels": ["keys", "unknown_panel"],
            "oidc_rbac_enforced": True,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f71-panel-bad-1",
        },
    )
    assert bad_panel.status_code == 400
    assert bad_panel.headers.get("cache-control") == "no-store"

    prompt = "enforce-zero-trust"
    resp = client.post(
        ROUTE_PREFIX,
        json={
            "workspace_slug": "sovereign-prod",
            "dashboard_load_ms": 42.0,
            "log_row_count": 5000,
            "policy_prompt": prompt,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f71-valid-1",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["created"] is True
    item = body["item"]
    assert item["workspace_slug"] == "sovereign-prod"
    assert item["active_panels"] == ["keys", "finops", "dlp", "evals", "loras"]
    assert item["oidc_rbac_enforced"] is True
    assert item["dashboard_load_ms"] < 100.0
    assert item["load_sla_met"] is True
    assert item["log_row_count"] == 5000
    assert item["clickhouse_offload_used"] is False
    expected_digest = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    assert item["copilot_policy_digest"] == expected_digest
    assert item["status"] == "active"
    assert item["version"] == 1
    assert len(item["payload_hash"]) == 64
    assert len(item["audit_checksum"]) == 64
    assert body["event"]["specversion"] == "1.0"


def test_f71_clickhouse_offload_and_idempotency(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)
    payload = {
        "workspace_slug": "audit-heavy-ws",
        "active_panels": ["keys", "finops", "dlp", "evals", "loras"],
        "oidc_rbac_enforced": True,
        "dashboard_load_ms": 88.5,
        "log_row_count": 250_000,
        "policy_prompt": "offload-logs-to-r07",
    }
    first = client.post(
        f"{ROUTE_PREFIX}/execute",
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f71-ch-1",
        },
    )
    assert first.status_code == 201
    item = first.json()["item"]
    assert item["log_row_count"] == 250_000
    assert item["clickhouse_offload_used"] is True
    assert item["status"] == "clickhouse_offloaded"

    replay = client.post(
        ROUTE_PREFIX,
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f71-ch-1",
        },
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item["id"]

    conflict_payload = dict(payload, dashboard_load_ms=120.0)
    conflict = client.post(
        ROUTE_PREFIX,
        json=conflict_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f71-ch-1",
        },
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"


def test_f71_isolation_locking_stream_and_delete(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    created = client.post(
        ROUTE_PREFIX,
        json={
            "workspace_slug": "lifecycle-ws",
            "dashboard_load_ms": 35.0,
            "log_row_count": 1000,
            "oidc_rbac_enforced": True,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f71-life-1",
        },
    )
    assert created.status_code == 201
    record_id = created.json()["item"]["id"]

    cross_get = client.get(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert cross_get.status_code == 404
    assert cross_get.headers.get("cache-control") == "no-store"

    cross_patch = client.patch(
        f"{ROUTE_PREFIX}/{record_id}",
        json={"expected_version": 1, "status": "archived"},
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert cross_patch.status_code == 404

    cross_delete = client.delete(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert cross_delete.status_code == 404

    list_b = client.get(
        f"{ROUTE_PREFIX}/items",
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert list_b.status_code == 200
    assert list_b.json()["count"] == 0

    stale = client.patch(
        f"{ROUTE_PREFIX}/{record_id}",
        json={"expected_version": 9, "status": "archived"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert stale.status_code == 409
    assert stale.headers.get("cache-control") == "no-store"

    updated = client.patch(
        f"{ROUTE_PREFIX}/{record_id}",
        json={"expected_version": 1, "status": "archived"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert updated.status_code == 200
    assert updated.json()["item"]["version"] == 2
    assert updated.json()["item"]["status"] == "archived"

    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json={
            "workspace_slug": "stream-ws",
            "dashboard_load_ms": 50.0,
            "log_row_count": 2000,
            "oidc_rbac_enforced": True,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f71-sse-1",
        },
    )
    assert sse.status_code == 200
    assert "event: started" in sse.text
    assert "event: completed" in sse.text

    deleted = client.delete(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "id": record_id}

    after_get = client.get(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert after_get.status_code == 404

    after_delete = client.delete(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert after_delete.status_code == 404
