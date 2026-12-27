"""Isolated regression tests for R38-F74 (Batch 15)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch15_f74_routes import (
    ROUTE_PREFIX as F74_PREFIX,
)
from openjarvis.server.batch15_f74_routes import (
    router as f74_router,
)

_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_client(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch15_f74_f75.sqlite")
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
    app.include_router(f74_router)
    return TestClient(app), key_a, key_b


def test_f74_semantic_rate_limiter_and_stream_refund(tmp_path: Path) -> None:
    client, key_a, key_b = _make_client(tmp_path)
    unauth = client.get(F74_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}

    # Admitted + stream abort refunds unused tokens
    payload = {
        "model_tier": "frontier-100k",
        "tpm_limit": 200_000,
        "requested_tokens": 100_000,
        "active_streams": 4,
        "max_concurrent_streams": 16,
        "stream_aborted": True,
        "unused_tokens": 60_000,
    }
    res = client.post(
        F74_PREFIX, json=payload, headers={**headers_a, "Idempotency-Key": "f74-1"}
    )
    assert res.status_code == 201
    item = res.json()["item"]
    assert item["allowed"] is True
    assert item["refunded_tokens"] == 60_000
    assert item["net_charged_tokens"] == 40_000
    assert item["check_sla_met"] is True
    assert item["status"] == "refunded"

    # Over TPM limit -> throttled
    throttled = client.post(
        F74_PREFIX,
        json={
            **payload,
            "requested_tokens": 250_000,
            "stream_aborted": False,
            "unused_tokens": 0,
        },
        headers={**headers_a, "Idempotency-Key": "f74-2"},
    )
    assert throttled.status_code == 201
    assert throttled.json()["item"]["allowed"] is False
    assert throttled.json()["item"]["status"] == "throttled"

    # Idempotency replay 200, conflict 409, cross-tenant 404, optimistic lock, delete
    assert (
        client.post(
            F74_PREFIX, json=payload, headers={**headers_a, "Idempotency-Key": "f74-1"}
        ).status_code
        == 200
    )
    assert (
        client.post(
            F74_PREFIX,
            json={**payload, "active_streams": 5},
            headers={**headers_a, "Idempotency-Key": "f74-1"},
        ).status_code
        == 409
    )
    rec_id = item["id"]
    assert client.get(f"{F74_PREFIX}/{rec_id}", headers=headers_b).status_code == 404
    assert (
        client.patch(
            f"{F74_PREFIX}/{rec_id}",
            json={"expected_version": 1, "status": "archived"},
            headers=headers_a,
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"{F74_PREFIX}/{rec_id}",
            json={"expected_version": 1, "status": "admitted"},
            headers=headers_a,
        ).status_code
        == 409
    )
    assert client.delete(f"{F74_PREFIX}/{rec_id}", headers=headers_a).status_code == 200
