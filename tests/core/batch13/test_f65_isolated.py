"""Isolated regression tests for R38-F65 (Batch 13)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch13_f65_routes import (
    ROUTE_PREFIX as F65_PREFIX,
)
from openjarvis.server.batch13_f65_routes import (
    router as f65_router,
)

_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_client(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch13_f64_f65.sqlite")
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
    app.include_router(f65_router)
    return TestClient(app), key_a, key_b


def test_f65_edge_mesh_on_device_and_retry(tmp_path: Path) -> None:
    client, key_a, key_b = _make_client(tmp_path)
    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}

    # Cloud egress forbidden -> 400
    bad = client.post(
        F65_PREFIX,
        json={
            "model_gguf": "qwen2.5-7b-q4_k_m.gguf",
            "peer_nodes": ["macbook-m4-npu"],
            "allow_cloud_egress": True,
        },
        headers={**headers_a, "Idempotency-Key": "f65-bad"},
    )
    assert bad.status_code == 400

    # Peer drop triggers seamless retry to healthy mTLS peer
    ok = client.post(
        F65_PREFIX,
        json={
            "model_gguf": "qwen2.5-7b-q4_k_m.gguf",
            "peer_nodes": ["peer-npu-01", "peer-npu-02"],
            "dropped_peer_id": "peer-npu-01",
            "pooled_tok_per_sec": 58.5,
            "mtls_verified": True,
        },
        headers={**headers_a, "Idempotency-Key": "f65-ok"},
    )
    assert ok.status_code == 201
    item = ok.json()["item"]
    assert item["selected_peer_id"] == "peer-npu-02"
    assert item["seamless_retry_used"] is True
    assert item["throughput_sla_met"] is True
    assert item["status"] == "rerouted"

    # SSE stream, cross-tenant 404, and delete
    sse = client.post(
        f"{F65_PREFIX}/stream",
        json={
            "model_gguf": "llama3.2-3b-q4.gguf",
            "peer_nodes": ["peer-npu-02"],
            "pooled_tok_per_sec": 45.0,
        },
        headers={**headers_a, "Idempotency-Key": "f65-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text

    rec_id = item["id"]
    assert client.get(f"{F65_PREFIX}/{rec_id}", headers=headers_b).status_code == 404
    assert client.delete(f"{F65_PREFIX}/{rec_id}", headers=headers_a).status_code == 200
    assert client.get(f"{F65_PREFIX}/{rec_id}", headers=headers_a).status_code == 404
