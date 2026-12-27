"""Isolated regression tests for R38-F28 (Batch 06)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch6_f28_routes import ROUTE_PREFIX as F28_PREFIX
from openjarvis.server.batch6_f28_routes import router as f28_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch06_main.db")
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
    app.include_router(f28_router)
    return TestClient(app), key_a, key_b


def test_f28_lightrag_two_hop_and_cycle_guard(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F28_PREFIX).status_code == 401

    payload = {
        "graph_namespace": "prod-knowledge",
        "seed_entity": "OpenJarvis",
        "entities": ["OpenJarvis", "LightRAG", "SQLiteWAL"],
        "edges": [
            {
                "source": "OpenJarvis",
                "target": "LightRAG",
                "relation": "uses",
                "weight": 0.9,
            },
            {
                "source": "LightRAG",
                "target": "SQLiteWAL",
                "relation": "persists_to",
                "weight": 0.8,
            },
        ],
        "enforce_acyclic": True,
    }
    created = client.post(
        F28_PREFIX,
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f28-k1"},
    )
    assert created.status_code == 201
    item = created.json()["item"]
    assert item["two_hop_context"]["hop1_count"] == 1
    assert item["two_hop_context"]["hop2_count"] == 1
    assert item["two_hop_context"]["hop2"][0]["entity"] == "SQLiteWAL"
    assert item["sla_met"] is True
    item_id = item["id"]

    # Cyclic graph with enforce_acyclic=True returns 400
    cyclic = {
        **payload,
        "edges": [
            *payload["edges"],
            {
                "source": "SQLiteWAL",
                "target": "OpenJarvis",
                "relation": "loops_to",
                "weight": 1.0,
            },
        ],
    }
    assert (
        client.post(
            F28_PREFIX,
            json=cyclic,
            headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f28-cyc"},
        ).status_code
        == 400
    )

    # Cross-tenant denied
    assert (
        client.get(
            f"{F28_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )

    # SSE stream
    sse = client.post(
        f"{F28_PREFIX}/stream",
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f28-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text
