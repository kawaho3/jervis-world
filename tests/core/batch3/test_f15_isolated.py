"""Isolated regression tests for R38-F15 (Batch 03)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch3_f15_routes import (
    ROUTE_PREFIX as F15_PREFIX,
)
from openjarvis.server.batch3_f15_routes import (
    router as f15_router,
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
    app.include_router(f15_router)
    return TestClient(app), key_a, key_b


def test_f15_ci_quality_gate_pass_fail_and_isolation(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F15_PREFIX).status_code == 401

    pass_payload = {
        "suite_name": "jervis-batch03-ci",
        "commit_sha": "abcdef1234567",
        "max_p95_latency_ms": 300.0,
        "max_error_rate": 0.0,
        "min_pass_rate": 1.0,
        "cases": [
            {
                "case_id": "c1",
                "category": "contract",
                "passed": True,
                "latency_ms": 45.0,
            },
            {"case_id": "c2", "category": "load", "passed": True, "latency_ms": 120.0},
            {
                "case_id": "c3",
                "category": "regression",
                "passed": True,
                "latency_ms": 210.0,
            },
        ],
    }
    res = client.post(
        F15_PREFIX,
        json=pass_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f15-idem-pass",
        },
    )
    assert res.status_code == 201
    item = res.json()["item"]
    assert item["gate_verdict"] == "PASS"
    assert item["p95_latency_ms"] == 210.0
    assert item["pass_rate"] == 1.0
    item_id = item["id"]

    # Fail-closed when latency or pass rate breaches threshold
    fail_payload = {
        "suite_name": "jervis-batch03-ci",
        "commit_sha": "9999999abcdef",
        "max_p95_latency_ms": 100.0,
        "max_error_rate": 0.0,
        "min_pass_rate": 1.0,
        "cases": [
            {
                "case_id": "c1",
                "category": "contract",
                "passed": True,
                "latency_ms": 45.0,
            },
            {
                "case_id": "c2",
                "category": "load",
                "passed": False,
                "latency_ms": 420.0,
                "is_error": True,
            },
        ],
    }
    fail_res = client.post(
        F15_PREFIX,
        json=fail_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f15-idem-fail",
        },
    )
    assert fail_res.status_code == 201
    assert fail_res.json()["item"]["gate_verdict"] == "FAIL"
    assert fail_res.json()["item"]["status"] == "failed"

    # Cross-tenant delete denied
    assert (
        client.delete(
            f"{F15_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )

    # Optimistic lock & SSE stream
    assert (
        client.put(
            f"{F15_PREFIX}/{item_id}",
            json={"expected_version": 99, "status": "acknowledged"},
            headers={"Authorization": f"Bearer {key_a}"},
        ).status_code
        == 409
    )
    sse = client.post(
        f"{F15_PREFIX}/stream",
        json=pass_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f15-idem-sse",
        },
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text
