"""Isolated regression tests for R38-F22 (Batch 05)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch5.f22_crdt_collab import CRDTOperation, merge_lww_crdt
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch5_f22_routes import ROUTE_PREFIX as F22_PREFIX
from openjarvis.server.batch5_f22_routes import router as f22_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch05_main.db")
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
    app.include_router(f22_router)
    return TestClient(app), key_a, key_b


def test_f22_crdt_commutativity_and_lifecycle(tmp_path: Path) -> None:
    # Verify LWW CRDT commutativity regardless of operation delivery order
    op1 = CRDTOperation(key="title", value="Draft", lamport_ts=1, client_id="alice")
    op2 = CRDTOperation(key="title", value="Final", lamport_ts=2, client_id="bob")
    s1, v1, d1 = merge_lww_crdt({}, {}, [op1, op2])
    s2, v2, d2 = merge_lww_crdt({}, {}, [op2, op1])
    assert s1 == s2 and v1 == v2 and d1 == d2
    assert s1["title"]["value"] == "Final"

    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F22_PREFIX).status_code == 401
    assert client.get(F22_PREFIX).headers.get("cache-control") == "no-store"

    payload = {
        "document_id": "doc-roadmap-01",
        "operations": [
            {"key": "title", "value": "Spec v1", "lamport_ts": 1, "client_id": "u1"},
            {"key": "body", "value": "Initial", "lamport_ts": 1, "client_id": "u2"},
        ],
        "active_editors": ["u1", "u2"],
        "propagation_p95_ms": 18.5,
    }
    headers_a = {"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f22-k1"}
    created = client.post(F22_PREFIX, json=payload, headers=headers_a)
    assert created.status_code == 201
    item = created.json()["item"]
    assert item["sla_met"] is True
    assert item["state_vector"] == {"u1": 1, "u2": 1}
    item_id = item["id"]

    # Idempotency replay 200
    assert client.post(F22_PREFIX, json=payload, headers=headers_a).status_code == 200

    # Delta merge via PUT with optimistic lock
    merged = client.put(
        f"{F22_PREFIX}/{item_id}",
        json={
            "expected_version": 1,
            "delta_operations": [
                {
                    "key": "title",
                    "value": "Spec v2",
                    "lamport_ts": 3,
                    "client_id": "u3",
                }
            ],
        },
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert merged.status_code == 200
    assert merged.json()["item"]["merged_state"]["title"]["value"] == "Spec v2"
    assert merged.json()["item"]["version"] == 2

    # Stale version returns 409
    assert (
        client.put(
            f"{F22_PREFIX}/{item_id}",
            json={"expected_version": 1, "status": "compacted"},
            headers={"Authorization": f"Bearer {key_a}"},
        ).status_code
        == 409
    )

    # Cross-tenant read denied
    assert (
        client.get(
            f"{F22_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )

    # Delete + 404
    assert (
        client.delete(
            f"{F22_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_a}"}
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"{F22_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_a}"}
        ).status_code
        == 404
    )
