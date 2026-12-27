"""Isolated regression tests for R38-F50 (Batch 10)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch10_f50_routes import ROUTE_PREFIX as F50_PREFIX
from openjarvis.server.batch10_f50_routes import router as f50_router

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
    app.include_router(f50_router)
    return TestClient(app), key_a, key_b


def test_f50_otel_trace_pii_scrub_and_guards(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F50_PREFIX).status_code == 401

    created = client.post(
        F50_PREFIX,
        json={
            "trace_id": "trace-0123456789abcdef",
            "model_name": "qwen-2.5-32b",
            "latency_ms": 42.5,
            "eval_score": 0.98,
            "pii_scrub": True,
            "attributes": {"prompt": "Email alice@corp.io SSN 123-45-6789"},
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f50-k1"},
    )
    assert created.status_code == 201
    item = created.json()["item"]
    prompt_attr = item["payload"]["attributes"]["prompt"]
    assert "alice@corp.io" not in prompt_attr
    assert "123-45-6789" not in prompt_attr
    span_id = item["id"]

    assert (
        client.get(
            f"{F50_PREFIX}/{span_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )
    assert (
        client.put(
            f"{F50_PREFIX}/{span_id}",
            json={"expected_version": 5, "status": "exported_r07"},
            headers={"Authorization": f"Bearer {key_a}"},
        ).status_code
        == 409
    )

    sse = client.post(
        f"{F50_PREFIX}/stream",
        json={
            "trace_id": "trace-fedcba9876543210",
            "model_name": "llama-3.3-70b",
            "latency_ms": 18.2,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f50-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text
