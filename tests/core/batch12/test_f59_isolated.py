"""Isolated regression tests for R38-F59 (Batch 12)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch12_f59_routes import (
    ROUTE_PREFIX as F59_PREFIX,
)
from openjarvis.server.batch12_f59_routes import (
    router as f59_router,
)

_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_client(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch12_f59_f60.sqlite")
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
    app.include_router(f59_router)
    return TestClient(app), key_a, key_b


def test_f59_pruning_citations_and_crud(tmp_path: Path) -> None:
    client, key_a, key_b = _make_client(tmp_path)
    assert client.get(F59_PREFIX).status_code == 401
    # Spoofed headers without valid key must fail with 401
    spoof = client.get(F59_PREFIX, headers={"x-tenant-id": "tenant_a"})
    assert spoof.status_code == 401
    assert spoof.headers.get("cache-control") == "no-store"

    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}

    payload = {
        "chunks": [
            (
                "Please note that the sovereign router actually routes the traffic "
                "for the enterprise tenant with strict GDPR isolation [1]."
            ),
            (
                "Please note that the sovereign router actually routes the traffic "
                "for the enterprise tenant with strict GDPR isolation [1]."
            ),
            (
                "Furthermore the local pruner basically removes redundant filler "
                "words in order to save tokens [source: doc-42]."
            ),
        ],
        "similarity_floor": 0.50,
        "target_reduction_pct": 40.0,
    }
    res = client.post(
        F59_PREFIX, json=payload, headers={**headers_a, "Idempotency-Key": "f59-1"}
    )
    assert res.status_code == 201
    body = res.json()
    item = body["item"]
    assert item["deduped_chunk_count"] == 2
    assert item["token_reduction_pct"] >= 35.0
    assert "[1]" in item["pruned_text"]
    assert "[source: doc-42]" in item["pruned_text"]
    assert body["event"]["specversion"] == "1.0"

    # Idempotency replay -> 200; conflict -> 409
    replay = client.post(
        F59_PREFIX, json=payload, headers={**headers_a, "Idempotency-Key": "f59-1"}
    )
    assert replay.status_code == 200
    conflict = client.post(
        F59_PREFIX,
        json={**payload, "similarity_floor": 0.95},
        headers={**headers_a, "Idempotency-Key": "f59-1"},
    )
    assert conflict.status_code == 409

    # Cross-tenant isolation -> 404
    rec_id = item["id"]
    assert client.get(f"{F59_PREFIX}/{rec_id}", headers=headers_b).status_code == 404

    # Optimistic locking
    ok_upd = client.patch(
        f"{F59_PREFIX}/{rec_id}",
        json={"expected_version": 1, "status": "archived"},
        headers=headers_a,
    )
    assert ok_upd.status_code == 200
    assert ok_upd.json()["item"]["version"] == 2
    stale = client.patch(
        f"{F59_PREFIX}/{rec_id}",
        json={"expected_version": 1, "status": "pruned"},
        headers=headers_a,
    )
    assert stale.status_code == 409

    # SSE stream & Delete
    sse = client.post(
        f"{F59_PREFIX}/stream",
        json=payload,
        headers={**headers_a, "Idempotency-Key": "f59-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text

    assert client.delete(f"{F59_PREFIX}/{rec_id}", headers=headers_a).status_code == 200
    assert client.get(f"{F59_PREFIX}/{rec_id}", headers=headers_a).status_code == 404
