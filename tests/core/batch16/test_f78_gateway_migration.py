"""Regression tests for Batch 16 R38-F78 gateway migration."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch1._shared import canonical_json
from openjarvis.core.batch16.f78_gateway_migration import EVENT_TYPE_F78
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch16_f78_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
    router,
)

_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_client(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch16_f78.sqlite")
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
    app.include_router(router)
    return TestClient(app), key_a, key_b


def test_f78_health_and_unauthenticated(tmp_path: Path) -> None:
    client, _, _ = _make_client(tmp_path)
    for prefix in (ROUTE_PREFIX, ALIAS_PREFIX):
        health = client.get(f"{prefix}/health")
        assert health.status_code == 200
        body = health.json()
        assert body["status"] == "ok"
        assert body["feature"] == "R38-F78"
        assert body["openai_sdk_compat"] is True

        unauth = client.get(prefix)
        assert unauth.status_code == 401
        assert unauth.headers.get("cache-control") == "no-store"


def test_f78_gateway_validation_and_cutover_sla(tmp_path: Path) -> None:
    client, key_a, _ = _make_client(tmp_path)
    headers_a = {"Authorization": f"Bearer {key_a}"}

    # Unsupported gateway -> 400
    bad = client.post(
        ROUTE_PREFIX,
        json={
            "source_gateway": "custom-proxy",
            "config_routes": ["gpt-4o -> openai/gpt-4o"],
            "virtual_keys_count": 3,
        },
        headers={**headers_a, "Idempotency-Key": "f78-bad-gw"},
    )
    assert bad.status_code == 400
    assert bad.headers.get("cache-control") == "no-store"

    # Missing Idempotency-Key -> 400
    missing_key = client.post(
        ROUTE_PREFIX,
        json={
            "source_gateway": "litellm",
            "config_routes": ["gpt-4o -> openai/gpt-4o"],
            "virtual_keys_count": 2,
        },
        headers=headers_a,
    )
    assert missing_key.status_code == 400

    # All supported gateways accepted; check dual_run, cutover SLA, CloudEvent
    for idx, gw in enumerate(("litellm", "portkey", "openrouter")):
        cutover = 4.5 if idx < 2 else 12.0
        dual_run = idx != 1
        res = client.post(
            ROUTE_PREFIX,
            json={
                "source_gateway": gw,
                "config_routes": ["r1 -> openai/gpt-4o", "r2 -> anthropic/claude"],
                "virtual_keys_count": idx + 1,
                "dual_run_enabled": dual_run,
                "cutover_minutes": cutover,
            },
            headers={**headers_a, "Idempotency-Key": f"f78-gw-{gw}"},
        )
        assert res.status_code == 201
        data = res.json()
        item = data["item"]
        assert item["source_gateway"] == gw
        assert item["routes_translated"] == 2
        assert item["openai_sdk_compat"] is True
        assert item["adapter_shim_generated"] is False
        assert item["adapter_shim_sha256"] is None
        assert item["cutover_sla_met"] is (cutover < 10.0)
        expected_status = "dual_run" if dual_run else "cutover_complete"
        assert item["status"] == expected_status
        assert data["event"]["type"] == EVENT_TYPE_F78


def test_f78_custom_hooks_shim_idempotency_locking_isolation_sse(
    tmp_path: Path,
) -> None:
    client, key_a, key_b = _make_client(tmp_path)
    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}

    hooks = ["pre_call_pii_redact", "post_call_cost_log"]
    expected_sha = hashlib.sha256(canonical_json(hooks).encode("utf-8")).hexdigest()
    payload = {
        "source_gateway": "litellm",
        "config_routes": ["default -> openai/gpt-4.1"],
        "virtual_keys_count": 5,
        "custom_hooks": hooks,
        "dual_run_enabled": True,
        "cutover_minutes": 6.0,
    }

    created = client.post(
        ALIAS_PREFIX,
        json=payload,
        headers={**headers_a, "Idempotency-Key": "f78-shim-1"},
    )
    assert created.status_code == 201
    item = created.json()["item"]
    assert item["adapter_shim_generated"] is True
    assert item["adapter_shim_sha256"] == expected_sha
    assert item["status"] == "shim_generated"
    assert item["cutover_sla_met"] is True
    assert item["version"] == 1

    # Idempotency replay -> 200, conflict -> 409
    replay = client.post(
        ALIAS_PREFIX,
        json=payload,
        headers={**headers_a, "Idempotency-Key": "f78-shim-1"},
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item["id"]

    conflict = client.post(
        ALIAS_PREFIX,
        json={**payload, "virtual_keys_count": 9},
        headers={**headers_a, "Idempotency-Key": "f78-shim-1"},
    )
    assert conflict.status_code == 409

    rec_id = item["id"]

    # Cross-tenant isolation -> 404
    assert client.get(f"{ROUTE_PREFIX}/{rec_id}", headers=headers_b).status_code == 404
    assert (
        client.patch(
            f"{ROUTE_PREFIX}/{rec_id}",
            json={"expected_version": 1, "status": "archived"},
            headers=headers_b,
        ).status_code
        == 404
    )
    assert (
        client.delete(f"{ROUTE_PREFIX}/{rec_id}", headers=headers_b).status_code == 404
    )

    # Optimistic locking update: 200 then 409 on stale version
    upd = client.patch(
        f"{ROUTE_PREFIX}/{rec_id}",
        json={"expected_version": 1, "status": "cutover_complete"},
        headers=headers_a,
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2
    assert upd.json()["item"]["status"] == "cutover_complete"

    stale = client.patch(
        f"{ROUTE_PREFIX}/{rec_id}",
        json={"expected_version": 1, "status": "archived"},
        headers=headers_a,
    )
    assert stale.status_code == 409

    # SSE GET /stream on both prefixes
    sse = client.get(f"{ROUTE_PREFIX}/stream", headers=headers_a)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers.get("content-type", "")
    assert "event: started" in sse.text
    assert "event: snapshot" in sse.text
    assert "event: completed" in sse.text
    assert rec_id in sse.text

    # Delete and confirm 404
    deleted = client.delete(f"{ROUTE_PREFIX}/{rec_id}", headers=headers_a)
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert client.get(f"{ROUTE_PREFIX}/{rec_id}", headers=headers_a).status_code == 404
