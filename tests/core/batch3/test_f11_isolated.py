"""Isolated regression tests for R38-F11 (Batch 03)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch3_f11_routes import (
    ROUTE_PREFIX as F11_PREFIX,
)
from openjarvis.server.batch3_f11_routes import (
    router as f11_router,
)

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch03_main.db")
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
    app.include_router(f11_router)
    return TestClient(app), key_a, key_b


def test_f11_unauthenticated_rejected_with_no_store(tmp_path: Path) -> None:
    client, _, _ = _make_app(tmp_path)
    res = client.get(F11_PREFIX)
    assert res.status_code == 401
    assert res.headers.get("cache-control") == "no-store"


def test_f11_adaptive_sampling_lifecycle_and_slo_breach(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    headers_a = {
        "Authorization": f"Bearer {key_a}",
        "Idempotency-Key": "f11-idem-001",
    }
    payload = {
        "service_name": "jervis-gateway",
        "window_label": "2026-12-19T06:00Z",
        "head_sample_rate": 0.0,
        "high_latency_threshold_ms": 500.0,
        "cost_anomaly_threshold_usd": 0.25,
        "cpu_overhead_pct": 0.75,
        "spans": [
            {
                "trace_id": "tr_ok_01",
                "latency_ms": 40.0,
                "is_error": False,
                "cost_usd": 0.01,
            },
            {
                "trace_id": "tr_err_02",
                "latency_ms": 80.0,
                "is_error": True,
                "cost_usd": 0.02,
            },
            {
                "trace_id": "tr_slow_03",
                "latency_ms": 950.0,
                "is_error": False,
                "cost_usd": 0.01,
            },
            {
                "trace_id": "tr_cost_04",
                "latency_ms": 50.0,
                "is_error": False,
                "cost_usd": 0.90,
            },
        ],
    }

    created = client.post(F11_PREFIX, json=payload, headers=headers_a)
    assert created.status_code == 201
    body = created.json()
    assert body["created"] is True
    assert body["item"]["slo_verdict"] == "PASS"
    assert body["item"]["error_retention_rate"] == 1.0
    assert body["item"]["sampled_count"] == 3
    assert body["item"]["cost_anomaly_count"] == 1
    assert body["event"]["specversion"] == "1.0"
    item_id = body["item"]["id"]

    # Idempotent replay returns 200
    replay = client.post(F11_PREFIX, json=payload, headers=headers_a)
    assert replay.status_code == 200
    assert replay.json()["created"] is False

    # Idempotency conflict returns 409
    mutated = {**payload, "window_label": "2026-12-19T07:00Z"}
    conflict = client.post(F11_PREFIX, json=mutated, headers=headers_a)
    assert conflict.status_code == 409

    # Cross-tenant read returns 403
    cross = client.get(
        f"{F11_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
    )
    assert cross.status_code == 403

    # Optimistic lock update succeeds on v1, conflicts on stale v1
    upd_ok = client.put(
        f"{F11_PREFIX}/{item_id}",
        json={"expected_version": 1, "status": "paused"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert upd_ok.status_code == 200
    assert upd_ok.json()["item"]["version"] == 2

    upd_stale = client.put(
        f"{F11_PREFIX}/{item_id}",
        json={"expected_version": 1, "status": "archived"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert upd_stale.status_code == 409

    # CPU overhead >= 1.5% triggers SLO BREACH
    breach_payload = {**payload, "cpu_overhead_pct": 2.4}
    breach = client.post(
        F11_PREFIX,
        json=breach_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f11-idem-breach",
        },
    )
    assert breach.status_code == 201
    assert breach.json()["item"]["slo_verdict"] == "BREACH"

    # SSE stream
    sse = client.post(
        f"{F11_PREFIX}/stream",
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f11-idem-sse",
        },
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text

    # Delete + 404
    deleted = client.delete(
        f"{F11_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_a}"}
    )
    assert deleted.status_code == 200
    assert (
        client.get(
            f"{F11_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_a}"}
        ).status_code
        == 404
    )
