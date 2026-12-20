"""Positive & negative integration tests for Batch 13 R38-F63."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch13_f63_routes import ALIAS_PREFIX as F63_ALIAS
from openjarvis.server.batch13_f63_routes import ROUTE_PREFIX as F63_PREFIX
from openjarvis.server.batch13_f63_routes import router as f63_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch13_f63.db")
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
    app.include_router(f63_router)
    return TestClient(app), key_a, key_b


def test_f63_unauth_health_and_validation(tmp_path: Path) -> None:
    client, key_a, _ = _make_app(tmp_path)
    unauth = client.get(F63_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    health = client.get(f"{F63_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F63"

    blank_model = client.post(
        F63_PREFIX,
        json={"model_id": "   ", "complexity_score": 0.2},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f63-blank"},
    )
    assert blank_model.status_code == 400
    assert blank_model.headers.get("cache-control") == "no-store"


def test_f63_bounded_escalation_idempotency_and_crud(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)

    low_payload = {
        "model_id": "gpt-reasoning-mini",
        "complexity_score": 0.20,
        "confidence_score": 0.90,
        "max_budget_tokens": 8192,
    }
    low_res = client.post(
        F63_PREFIX,
        json=low_payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f63-low"},
    )
    assert low_res.status_code == 201
    low_item = low_res.json()["item"]
    assert low_item["base_effort"] == "low"
    assert low_item["effective_effort"] == "low"
    assert low_item["auto_escalated"] is False
    assert low_item["status"] == "bounded"
    assert low_item["estimated_spend_reduction_pct"] >= 45.0
    assert low_item["classify_latency_ms"] < 5.0
    assert low_res.json()["event"]["specversion"] == "1.0"

    replay = client.post(
        F63_PREFIX,
        json=low_payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f63-low"},
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == low_item["id"]

    conflict = client.post(
        F63_PREFIX,
        json={**low_payload, "complexity_score": 0.85},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f63-low"},
    )
    assert conflict.status_code == 409

    esc = client.post(
        f"{F63_ALIAS}/execute",
        json={
            "model_id": "gpt-reasoning-mini",
            "complexity_score": 0.25,
            "confidence_score": 0.55,
            "max_budget_tokens": 8192,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f63-esc"},
    )
    assert esc.status_code == 201
    esc_item = esc.json()["item"]
    assert esc_item["base_effort"] == "low"
    assert esc_item["effective_effort"] == "medium"
    assert esc_item["auto_escalated"] is True
    assert esc_item["status"] == "escalated"

    item_id = low_item["id"]
    assert (
        client.get(
            f"{F63_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"{F63_PREFIX}/{item_id}",
            json={"expected_version": 1, "status": "archived"},
            headers={"Authorization": f"Bearer {key_b}"},
        ).status_code
        == 404
    )
    assert (
        client.delete(
            f"{F63_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 404
    )

    assert (
        client.patch(
            f"{F63_PREFIX}/{item_id}",
            json={"expected_version": 9, "status": "archived"},
            headers={"Authorization": f"Bearer {key_a}"},
        ).status_code
        == 409
    )

    patched = client.patch(
        f"{F63_PREFIX}/{item_id}",
        json={"expected_version": 1, "status": "archived"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert patched.status_code == 200
    assert patched.json()["item"]["status"] == "archived"
    assert patched.json()["item"]["version"] == 2

    sse = client.post(
        f"{F63_PREFIX}/stream",
        json={
            "model_id": "gpt-reasoning-mini",
            "complexity_score": 0.50,
            "confidence_score": 0.60,
            "max_budget_tokens": 4096,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f63-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text

    deleted = client.delete(
        f"{F63_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_a}"}
    )
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert (
        client.get(
            f"{F63_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_a}"}
        ).status_code
        == 404
    )
