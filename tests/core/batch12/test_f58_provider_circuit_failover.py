"""Positive & negative integration tests for Batch 12 R38-F58."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch12_f58_routes import ALIAS_PREFIX as F58_ALIAS
from openjarvis.server.batch12_f58_routes import ROUTE_PREFIX as F58_PREFIX
from openjarvis.server.batch12_f58_routes import router as f58_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch12_f58.db")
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
    app.include_router(f58_router)
    return TestClient(app), key_a, key_b


def test_f58_unauth_health_and_validation(tmp_path: Path) -> None:
    client, key_a, _ = _make_app(tmp_path)
    unauth = client.get(F58_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    health = client.get(f"{F58_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F58"

    same_provider = client.post(
        F58_PREFIX,
        json={
            "primary_provider": "OpenAI",
            "fallback_provider": "openai",
            "observed_ttft_ms": 180.0,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f58-same"},
    )
    assert same_provider.status_code == 400
    assert same_provider.headers.get("cache-control") == "no-store"

    ctx_mismatch = client.post(
        F58_PREFIX,
        json={
            "primary_provider": "openai",
            "fallback_provider": "anthropic",
            "observed_ttft_ms": 180.0,
            "required_context_tokens": 200_000,
            "fallback_context_window": 128_000,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f58-ctx"},
    )
    assert ctx_mismatch.status_code == 400
    assert "Context mismatch" in ctx_mismatch.json()["detail"]["message"]


def test_f58_healthy_failover_idempotency_and_crud(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)

    healthy_payload = {
        "primary_provider": "openai",
        "fallback_provider": "anthropic",
        "observed_ttft_ms": 200.0,
        "prior_ewma_ttft_ms": 300.0,
        "error_rate_pct": 0.5,
        "http_status_code": 200,
        "required_context_tokens": 8192,
        "fallback_context_window": 128_000,
    }
    healthy = client.post(
        F58_PREFIX,
        json=healthy_payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f58-ok"},
    )
    assert healthy.status_code == 201
    ok_item = healthy.json()["item"]
    assert ok_item["active_provider"] == "openai"
    assert ok_item["breaker_state"] == "closed"
    assert ok_item["failover_triggered"] is False
    assert ok_item["status"] == "healthy"
    assert ok_item["ewma_ttft_ms"] == 270.0
    assert healthy.json()["event"]["specversion"] == "1.0"

    replay = client.post(
        F58_PREFIX,
        json=healthy_payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f58-ok"},
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == ok_item["id"]

    conflict = client.post(
        F58_PREFIX,
        json={**healthy_payload, "http_status_code": 529},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f58-ok"},
    )
    assert conflict.status_code == 409

    for code in (429, 529):
        fo = client.post(
            f"{F58_ALIAS}/execute",
            json={
                "primary_provider": "openai",
                "fallback_provider": "anthropic",
                "observed_ttft_ms": 400.0,
                "http_status_code": code,
            },
            headers={
                "Authorization": f"Bearer {key_a}",
                "Idempotency-Key": f"f58-fo-{code}",
            },
        )
        assert fo.status_code == 201
        fo_item = fo.json()["item"]
        assert fo_item["active_provider"] == "anthropic"
        assert fo_item["breaker_state"] == "open"
        assert fo_item["failover_triggered"] is True
        assert fo_item["status"] == "failed_over"
        assert fo_item["failover_switch_ms"] < 200.0

    item_id = ok_item["id"]
    assert (
        client.get(
            f"{F58_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"{F58_PREFIX}/{item_id}",
            json={"expected_version": 1, "status": "archived"},
            headers={"Authorization": f"Bearer {key_b}"},
        ).status_code
        == 404
    )
    assert (
        client.delete(
            f"{F58_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 404
    )

    assert (
        client.patch(
            f"{F58_PREFIX}/{item_id}",
            json={"expected_version": 9, "status": "archived"},
            headers={"Authorization": f"Bearer {key_a}"},
        ).status_code
        == 409
    )

    patched = client.patch(
        f"{F58_PREFIX}/{item_id}",
        json={"expected_version": 1, "status": "archived"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert patched.status_code == 200
    assert patched.json()["item"]["status"] == "archived"
    assert patched.json()["item"]["version"] == 2

    sse = client.post(
        f"{F58_PREFIX}/stream",
        json={
            "primary_provider": "openai",
            "fallback_provider": "anthropic",
            "observed_ttft_ms": 2500.0,
            "prior_ewma_ttft_ms": 2100.0,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f58-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text

    deleted = client.delete(
        f"{F58_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_a}"}
    )
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert (
        client.get(
            f"{F58_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_a}"}
        ).status_code
        == 404
    )
