"""Tests for R38-F48: Deterministic GBNF/JSON Schema Gate."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch1._shared import Batch01ValidationError
from openjarvis.core.batch10.f48_json_schema_gate import (
    EVENT_TYPE_F48,
    JsonSchemaGateRepository,
    evaluate_json_schema_gate,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch10_f48_routes import ALIAS_PREFIX, ROUTE_PREFIX, router

SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _build_client(tmp_path: Path) -> tuple[TestClient, str, str, str]:
    db_path = tmp_path / "f48_test.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(auth_repo, signing_secret=SIGNING_SECRET)
    repo = JsonSchemaGateRepository(str(db_path))

    writer_a = auth_repo.create_api_key(
        tenant_id="tenant-a",
        actor_id="actor-a-writer",
        roles=("writer",),
    )
    reader_a = auth_repo.create_api_key(
        tenant_id="tenant-a",
        actor_id="actor-a-reader",
        roles=("reader",),
    )
    writer_b = auth_repo.create_api_key(
        tenant_id="tenant-b",
        actor_id="actor-b-writer",
        roles=("writer",),
    )

    app = FastAPI()
    app.state.platform_db_path = str(db_path)
    app.state.platform_auth_guard = guard
    app.state.batch10_f48_repo = repo
    app.include_router(router)
    return TestClient(app), writer_a, reader_a, writer_b


def test_evaluate_valid_and_repair_and_type_checks() -> None:
    valid, repairs, parsed, errors = evaluate_json_schema_gate(
        raw_output='{"name": "alpha", "count": 3, "ok": true}',
        required_fields=["name", "count"],
        field_types={"name": "string", "count": "integer", "ok": "boolean"},
        max_repairs=2,
    )
    assert valid is True
    assert repairs == 0
    assert parsed == {"name": "alpha", "count": 3, "ok": True}
    assert errors == []

    # Markdown fence + trailing comma + surrounding prose
    messy = 'Here you go:\n```json\n{"name": "beta", "count": 2,}\n```\nDone.'
    valid, repairs, parsed, errors = evaluate_json_schema_gate(
        raw_output=messy,
        required_fields=["name", "count"],
        field_types={"name": "string", "count": "integer"},
        max_repairs=2,
    )
    assert valid is True
    assert repairs == 2
    assert parsed["name"] == "beta"
    assert errors == []

    # Bool must not match integer/number
    valid, _, _, errors = evaluate_json_schema_gate(
        raw_output='{"count": true, "score": false}',
        required_fields=[],
        field_types={"count": "integer", "score": "number"},
        max_repairs=2,
    )
    assert valid is False
    assert "invalid_field_type:count:expected_integer" in errors
    assert "invalid_field_type:score:expected_number" in errors


def test_evaluate_rejects_max_repairs_over_two() -> None:
    with pytest.raises(Batch01ValidationError):
        evaluate_json_schema_gate(
            raw_output="{}",
            required_fields=[],
            field_types={},
            max_repairs=3,
        )


def test_routes_crud_idempotency_auth_and_alias(tmp_path: Path) -> None:
    client, writer_a, reader_a, writer_b = _build_client(tmp_path)

    # Health check on both prefixes
    for prefix in (ROUTE_PREFIX, ALIAS_PREFIX):
        resp = client.get(f"{prefix}/health")
        assert resp.status_code == 200
        assert resp.json()["feature"] == "R38-F48"

    # Unauthenticated request rejected with Cache-Control: no-store
    unauth = client.get(
        ROUTE_PREFIX,
        headers={"x-tenant-id": "tenant-a", "x-actor-role": "admin"},
    )
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    # Reader cannot execute writes
    payload = {
        "schema_name": "order_v1",
        "raw_output": '```json\n{"id": "o1", "qty": 2, "tags": ["a"],}\n```',
        "required_fields": ["id", "qty", "tags"],
        "field_types": {"id": "string", "qty": "integer", "tags": "array"},
        "max_repairs": 2,
    }
    forbidden = client.post(
        ROUTE_PREFIX,
        json=payload,
        headers={"Authorization": f"Bearer {reader_a}", "Idempotency-Key": "k-read"},
    )
    assert forbidden.status_code == 403
    assert forbidden.headers.get("cache-control") == "no-store"

    # Reject max_repairs > 2 with HTTP 400
    bad_repairs = client.post(
        ROUTE_PREFIX,
        json={**payload, "max_repairs": 3},
        headers={"Authorization": f"Bearer {writer_a}", "Idempotency-Key": "k-bad"},
    )
    assert bad_repairs.status_code == 400
    assert bad_repairs.headers.get("cache-control") == "no-store"

    # Missing Idempotency-Key returns 400
    no_idem = client.post(
        ROUTE_PREFIX,
        json=payload,
        headers={"Authorization": f"Bearer {writer_a}"},
    )
    assert no_idem.status_code == 400

    # Create (201) + CloudEvent envelope
    created_resp = client.post(
        f"{ROUTE_PREFIX}/execute",
        json=payload,
        headers={"Authorization": f"Bearer {writer_a}", "Idempotency-Key": "k-1"},
    )
    assert created_resp.status_code == 201
    body = created_resp.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F48
    item = body["item"]
    assert item["valid"] is True
    assert item["repair_attempts"] == 2
    assert item["status"] == "validated"
    item_id = item["id"]

    # Idempotent replay returns 200
    replay = client.post(
        ALIAS_PREFIX,
        json=payload,
        headers={"Authorization": f"Bearer {writer_a}", "Idempotency-Key": "k-1"},
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item_id

    # Idempotency conflict returns 409
    conflict = client.post(
        ROUTE_PREFIX,
        json={**payload, "schema_name": "order_v2"},
        headers={"Authorization": f"Bearer {writer_a}", "Idempotency-Key": "k-1"},
    )
    assert conflict.status_code == 409

    # Cross-tenant isolation on GET/PUT/DELETE
    cross_get = client.get(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers={"Authorization": f"Bearer {writer_b}"},
    )
    assert cross_get.status_code == 403
    cross_put = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={"expected_version": 1, "status": "reviewed"},
        headers={"Authorization": f"Bearer {writer_b}"},
    )
    assert cross_put.status_code == 403
    cross_del = client.delete(
        f"{ROUTE_PREFIX}/{item_id}",
        headers={"Authorization": f"Bearer {writer_b}"},
    )
    assert cross_del.status_code == 403

    # List, Get, Update (with version conflict), Stream, Delete
    listing = client.get(
        f"{ROUTE_PREFIX}/items",
        headers={"Authorization": f"Bearer {reader_a}"},
    )
    assert listing.status_code == 200
    assert listing.json()["count"] == 1

    updated = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        json={"expected_version": 1, "status": "reviewed"},
        headers={"Authorization": f"Bearer {writer_a}"},
    )
    assert updated.status_code == 200
    assert updated.json()["item"]["version"] == 2
    assert updated.json()["item"]["status"] == "reviewed"

    stale = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={"expected_version": 1, "status": "archived"},
        headers={"Authorization": f"Bearer {writer_a}"},
    )
    assert stale.status_code == 409

    stream_resp = client.post(
        f"{ROUTE_PREFIX}/stream",
        json=payload,
        headers={"Authorization": f"Bearer {writer_a}", "Idempotency-Key": "k-sse"},
    )
    assert stream_resp.status_code == 200
    assert "text/event-stream" in stream_resp.headers["content-type"]
    assert "event: started" in stream_resp.text
    assert "event: completed" in stream_resp.text

    deleted = client.delete(
        f"{ALIAS_PREFIX}/{item_id}",
        headers={"Authorization": f"Bearer {writer_a}"},
    )
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "id": item_id}
