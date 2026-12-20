"""Positive & negative integration tests for R38-F12 MCP tool-schema contract."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch3.f12_mcp_tool_contract import EVENT_TYPE_F12
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch3_f12_routes import ALIAS_PREFIX, ROUTE_PREFIX, router

_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"
_VALID_CAP_TOKEN = "cap_live_0123456789abcdef"

_SAMPLE_SCHEMA: dict[str, Any] = {
    "required": ["query", "limit"],
    "properties": {
        "query": {"type": "string", "minLength": 2},
        "limit": {"type": "integer", "minimum": 1, "maximum": 50},
        "mode": {"type": "string", "enum": ["fast", "deep"]},
        "include_meta": {"type": "boolean"},
    },
}


def _hdr(api_key: str, idem: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {api_key}"}
    if idem is not None:
        headers["Idempotency-Key"] = idem
    return headers


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, Any]:
    db_path = tmp_path / "batch3_f12.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(auth_repo, signing_secret=_SIGNING_SECRET)
    alpha_admin = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice",
        roles=["admin"],
    )
    beta_writer = auth_repo.create_api_key(
        tenant_id="tenant-beta",
        actor_id="bob",
        roles=["writer"],
    )
    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.include_router(router)
    return {
        "client": TestClient(app),
        "alpha_admin": alpha_admin,
        "beta_writer": beta_writer,
    }


def test_unauthenticated_rejected_with_no_store(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    resp = client.get(ROUTE_PREFIX)
    assert resp.status_code == 401
    assert resp.headers.get("cache-control") == "no-store"

    # Raw tenant header without auth must still be rejected
    spoof = client.get(ALIAS_PREFIX, headers={"x-tenant-id": "tenant-alpha"})
    assert spoof.status_code == 401
    assert spoof.headers.get("cache-control") == "no-store"


def test_schema_validation_and_capability_token_errors(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    alpha: str = env["alpha_admin"]

    # Missing required property
    r_missing = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha, "k-f12-missing"),
        json={
            "tool_name": "search_docs",
            "capability_token": _VALID_CAP_TOKEN,
            "parameter_schema": _SAMPLE_SCHEMA,
            "arguments": {"query": "ok"},
        },
    )
    assert r_missing.status_code == 400
    assert r_missing.headers.get("cache-control") == "no-store"

    # Bool must not satisfy integer type
    r_bool_int = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha, "k-f12-bool"),
        json={
            "tool_name": "search_docs",
            "capability_token": _VALID_CAP_TOKEN,
            "parameter_schema": _SAMPLE_SCHEMA,
            "arguments": {"query": "ok", "limit": True},
        },
    )
    assert r_bool_int.status_code == 400

    # Constraint violation (minLength / maximum / enum)
    r_enum = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha, "k-f12-enum"),
        json={
            "tool_name": "search_docs",
            "capability_token": _VALID_CAP_TOKEN,
            "parameter_schema": _SAMPLE_SCHEMA,
            "arguments": {"query": "ok", "limit": 10, "mode": "invalid"},
        },
    )
    assert r_enum.status_code == 400

    # Invalid capability token (bad prefix and too short)
    r_bad_cap = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha, "k-f12-badcap"),
        json={
            "tool_name": "search_docs",
            "capability_token": "tok_short",
            "parameter_schema": _SAMPLE_SCHEMA,
            "arguments": {"query": "ok", "limit": 10},
        },
    )
    assert r_bad_cap.status_code == 400
    assert r_bad_cap.headers.get("cache-control") == "no-store"


def test_hitl_lifecycle_idempotency_optimistic_lock_isolation_and_delete(
    env: dict[str, Any],
) -> None:
    client: TestClient = env["client"]
    alpha: str = env["alpha_admin"]
    beta: str = env["beta_writer"]

    body: dict[str, Any] = {
        "tool_name": "delete_index",
        "schema_version": "2.0.0",
        "capability_token": _VALID_CAP_TOKEN,
        "parameter_schema": _SAMPLE_SCHEMA,
        "arguments": {"query": "prod", "limit": 5, "mode": "deep"},
        "risk_level": "high",
    }

    # Missing Idempotency-Key -> 400
    r_no_idem = client.post(ROUTE_PREFIX, headers=_hdr(alpha), json=body)
    assert r_no_idem.status_code == 400

    # Create high-risk invocation -> PENDING_APPROVAL (201)
    r_create = client.post(ROUTE_PREFIX, headers=_hdr(alpha, "k-f12-hitl"), json=body)
    assert r_create.status_code == 201
    data = r_create.json()
    assert data["created"] is True
    assert data["event"]["type"] == EVENT_TYPE_F12
    item = data["item"]
    item_id = item["id"]
    assert item["approval_state"] == "PENDING_APPROVAL"
    assert item["requires_human_approval"] == 1
    assert _VALID_CAP_TOKEN not in item["payload_json"]
    assert len(item["capability_token_hash"]) == 64

    # Idempotency replay -> 200
    r_replay = client.post(ROUTE_PREFIX, headers=_hdr(alpha, "k-f12-hitl"), json=body)
    assert r_replay.status_code == 200
    assert r_replay.json()["created"] is False
    assert r_replay.json()["item"]["id"] == item_id

    # Idempotency payload conflict -> 409
    conflict_body = {**body, "arguments": {"query": "other", "limit": 5}}
    r_conf = client.post(
        ROUTE_PREFIX, headers=_hdr(alpha, "k-f12-hitl"), json=conflict_body
    )
    assert r_conf.status_code == 409

    # Optimistic lock conflict -> 409
    r_lock = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=_hdr(alpha),
        json={"expected_version": 9, "approval_state": "APPROVED"},
    )
    assert r_lock.status_code == 409

    # Invalid direct transition PENDING_APPROVAL -> EXECUTED -> 400
    r_bad_tx = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=_hdr(alpha),
        json={"expected_version": 1, "approval_state": "EXECUTED"},
    )
    assert r_bad_tx.status_code == 400

    # Valid transition PENDING_APPROVAL -> APPROVED -> EXECUTED
    r_app = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=_hdr(alpha),
        json={"expected_version": 1, "approval_state": "APPROVED"},
    )
    assert r_app.status_code == 200
    assert r_app.json()["item"]["approval_state"] == "APPROVED"
    assert r_app.json()["item"]["version"] == 2

    r_exec = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers=_hdr(alpha),
        json={"expected_version": 2, "approval_state": "EXECUTED"},
    )
    assert r_exec.status_code == 200
    assert r_exec.json()["item"]["approval_state"] == "EXECUTED"
    assert r_exec.json()["item"]["version"] == 3

    # Cross-tenant isolation -> 403
    assert (
        client.get(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(beta)).status_code == 403
    )

    # Delete -> 200, subsequent GET -> 404
    assert (
        client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(alpha)).status_code
        == 200
    )
    assert (
        client.get(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(alpha)).status_code == 404
    )


def test_sse_stream_and_low_risk_auto_execute(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    alpha: str = env["alpha_admin"]

    r_sse = client.post(
        f"{ALIAS_PREFIX}/stream",
        headers=_hdr(alpha, "k-f12-sse"),
        json={
            "tool_name": "read_status",
            "capability_token": "r22_stream_token_0123456789",
            "parameter_schema": _SAMPLE_SCHEMA,
            "arguments": {"query": "health", "limit": 1, "include_meta": True},
            "risk_level": "low",
        },
    )
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.headers["content-type"]
    assert "event: started" in r_sse.text
    assert "event: completed" in r_sse.text
    assert '"approval_state": "EXECUTED"' in r_sse.text
