"""Isolated regression tests for R38-F75 (Batch 15)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch15_f75_routes import (
    ROUTE_PREFIX as F75_PREFIX,
)
from openjarvis.server.batch15_f75_routes import (
    router as f75_router,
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
    app.include_router(f75_router)
    return TestClient(app), key_a, key_b


def test_f75_skill_distillation_parity_and_overfit_guard(tmp_path: Path) -> None:
    client, key_a, key_b = _make_client(tmp_path)
    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}

    # Tenant-owned weights enforced -> 400
    bad = client.post(
        F75_PREFIX,
        json={
            "skill_name": "sql-analyst",
            "train_score_pct": 95.0,
            "holdout_score_pct": 94.0,
            "teacher_parity_pct": 94.5,
            "tenant_owned_weights": False,
        },
        headers={**headers_a, "Idempotency-Key": "f75-bad"},
    )
    assert bad.status_code == 400

    # Promoted 8B LoRA (>=92% teacher parity, no overfit)
    ok = client.post(
        F75_PREFIX,
        json={
            "skill_name": "sql-analyst",
            "train_score_pct": 95.0,
            "holdout_score_pct": 93.5,
            "teacher_parity_pct": 94.2,
            "cost_reduction_pct": 90.0,
        },
        headers={**headers_a, "Idempotency-Key": "f75-ok"},
    )
    assert ok.status_code == 201
    item = ok.json()["item"]
    assert item["parity_sla_met"] is True
    assert item["overfit_detected"] is False
    assert item["status"] == "promoted_lora"

    # Overfit detected on R16 holdout eval -> holdout_rejected
    overfit = client.post(
        F75_PREFIX,
        json={
            "skill_name": "sql-analyst",
            "train_score_pct": 99.0,
            "holdout_score_pct": 85.0,
            "teacher_parity_pct": 93.0,
        },
        headers={**headers_a, "Idempotency-Key": "f75-overfit"},
    )
    assert overfit.status_code == 201
    assert overfit.json()["item"]["overfit_detected"] is True
    assert overfit.json()["item"]["status"] == "holdout_rejected"

    # SSE stream, cross-tenant 404, delete
    sse = client.post(
        f"{F75_PREFIX}/stream",
        json={
            "skill_name": "triage-bot",
            "train_score_pct": 94.0,
            "holdout_score_pct": 93.0,
            "teacher_parity_pct": 93.0,
        },
        headers={**headers_a, "Idempotency-Key": "f75-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text

    rec_id = item["id"]
    assert client.get(f"{F75_PREFIX}/{rec_id}", headers=headers_b).status_code == 404
    assert client.delete(f"{F75_PREFIX}/{rec_id}", headers=headers_a).status_code == 200
    assert client.get(f"{F75_PREFIX}/{rec_id}", headers=headers_a).status_code == 404
