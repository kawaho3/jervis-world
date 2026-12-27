"""Positive & negative tests for R38-F08 Policy-Governed Agent Sandbox Runner."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch2.f08_sandbox_runner import (
    EVENT_TYPE_F08,
    PolicyViolationError,
    SandboxRunCreateRequest,
    SandboxRunnerRepository,
    evaluate_policy,
)
from openjarvis.core.platform_auth import (
    PlatformAuthGuard,
    SQLiteAuthRepository,
    sha256_hex,
)
from openjarvis.server.batch2_f08_routes import ALIAS_PREFIX, ROUTE_PREFIX, router


def _hdr(api_key: str, idem: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {api_key}"}
    if idem is not None:
        headers["Idempotency-Key"] = idem
    return headers


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, Any]:
    db_path = tmp_path / "batch2_f08.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    secret = "test-signing-secret-0123456789abcdef0123456789abcdef"
    guard = PlatformAuthGuard(auth_repo, signing_secret=secret)

    alpha_admin = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice-admin",
        roles=["admin"],
    )
    alpha_writer = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice-writer",
        roles=["writer"],
    )
    alpha_reader = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice-reader",
        roles=["reader"],
    )
    beta_admin = auth_repo.create_api_key(
        tenant_id="tenant-beta",
        actor_id="bob-admin",
        roles=["admin"],
    )

    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.include_router(router)

    client = TestClient(app)
    return {
        "client": client,
        "db_path": db_path,
        "alpha_admin": alpha_admin,
        "alpha_writer": alpha_writer,
        "alpha_reader": alpha_reader,
        "beta_admin": beta_admin,
    }


def test_health_and_alias_prefix(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    for prefix in (ROUTE_PREFIX, ALIAS_PREFIX):
        resp = client.get(f"{prefix}/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["feature"] == "R38-F08"
        assert body["policy_enforcement"] is True


def test_unauthenticated_and_spoofed_headers_rejected(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    for prefix in (ROUTE_PREFIX, ALIAS_PREFIX):
        resp = client.get(
            prefix,
            headers={
                "X-Tenant-Id": "tenant-alpha",
                "X-Actor-Roles": "admin",
            },
        )
        assert resp.status_code == 401
        assert resp.headers.get("cache-control") == "no-store"


def test_rbac_reader_blocked_and_missing_idempotency_key(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    alpha_reader: str = env["alpha_reader"]
    alpha_writer: str = env["alpha_writer"]

    r_denied = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_reader, "k-reader-blocked"),
        json={"entrypoint": "python3 agent.py"},
    )
    assert r_denied.status_code == 403
    assert r_denied.headers.get("cache-control") == "no-store"

    r_no_idem = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_writer),
        json={"entrypoint": "python3 agent.py"},
    )
    assert r_no_idem.status_code == 400
    assert r_no_idem.headers.get("cache-control") == "no-store"
    assert r_no_idem.json()["detail"]["code"] == "MISSING_IDEMPOTENCY_KEY"


@pytest.mark.parametrize(
    "capability",
    ["host_network", "raw_socket", "privileged_mount", "ptrace"],
)
def test_strict_profile_blocks_forbidden_capabilities(
    env: dict[str, Any],
    capability: str,
) -> None:
    client: TestClient = env["client"]
    alpha_admin: str = env["alpha_admin"]

    resp = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, f"k-strict-{capability}"),
        json={
            "runtime": "container",
            "policy_profile": "strict",
            "entrypoint": "/bin/sh -c id",
            "requested_capabilities": [capability],
        },
    )
    assert resp.status_code == 403
    assert resp.headers.get("cache-control") == "no-store"
    detail = resp.json()["detail"]
    assert detail["code"] == "POLICY_VIOLATION"
    assert capability in detail["denied_capabilities"]


def test_readonly_profile_records_denied_verdict(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    alpha_writer: str = env["alpha_writer"]

    resp = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_writer, "k-readonly-deny"),
        json={
            "runtime": "microvm",
            "policy_profile": "readonly",
            "entrypoint": "probe-net",
            "requested_capabilities": ["raw_socket", "host_network"],
        },
    )
    assert resp.status_code == 201
    item = resp.json()["item"]
    assert item["policy_verdict"] == "DENIED"
    assert item["status"] == "DENIED"
    assert item["exit_code"] == 126
    assert len(item["command_digest"]) == 64
    assert len(item["audit_checksum"]) == 64


def test_crud_idempotency_optimistic_lock_and_tenant_isolation(
    env: dict[str, Any],
) -> None:
    client: TestClient = env["client"]
    alpha_admin: str = env["alpha_admin"]
    alpha_reader: str = env["alpha_reader"]
    beta_admin: str = env["beta_admin"]

    payload = {
        "runtime": "wasm",
        "policy_profile": "strict",
        "entrypoint": "run-wasm --safe",
        "requested_capabilities": ["fs_read"],
        "memory_mb": 128,
        "timeout_ms": 2000,
    }

    # Create (201)
    r1 = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, "k-f08-1"),
        json=payload,
    )
    assert r1.status_code == 201
    body1 = r1.json()
    item = body1["item"]
    item_id = item["id"]
    assert body1["created"] is True
    assert item["policy_verdict"] == "ALLOWED"
    assert item["status"] == "COMPLETED"
    assert item["exit_code"] == 0
    assert len(item["command_digest"]) == 64
    assert len(item["audit_checksum"]) == 64
    assert body1["event"]["specversion"] == "1.0"
    assert body1["event"]["type"] == EVENT_TYPE_F08

    # Idempotent replay (200)
    r2 = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, "k-f08-1"),
        json=payload,
    )
    assert r2.status_code == 200
    assert r2.json()["created"] is False
    assert r2.json()["item"]["id"] == item_id

    # Idempotency conflict (409)
    r_conf = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, "k-f08-1"),
        json={**payload, "entrypoint": "different-entrypoint"},
    )
    assert r_conf.status_code == 409
    assert r_conf.headers.get("cache-control") == "no-store"

    # Reader can read and list own tenant items
    r_list = client.get(ROUTE_PREFIX, headers=_hdr(alpha_reader))
    assert r_list.status_code == 200
    assert r_list.json()["count"] == 1
    assert r_list.json()["items"][0]["id"] == item_id

    r_get = client.get(f"{ALIAS_PREFIX}/{item_id}", headers=_hdr(alpha_reader))
    assert r_get.status_code == 200
    assert r_get.json()["item"]["id"] == item_id

    # Optimistic lock conflict (409)
    r_bad_ver = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=_hdr(alpha_admin),
        json={"expected_version": 99, "status": "TERMINATED"},
    )
    assert r_bad_ver.status_code == 409
    assert r_bad_ver.headers.get("cache-control") == "no-store"

    # Valid update (200)
    r_upd = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=_hdr(alpha_admin),
        json={"expected_version": 1, "status": "TERMINATED"},
    )
    assert r_upd.status_code == 200
    updated = r_upd.json()["item"]
    assert updated["version"] == 2
    assert updated["status"] == "TERMINATED"
    assert updated["audit_checksum"] == sha256_hex(
        f"{item['audit_checksum']}:TERMINATED:2"
    )

    # Cross-tenant read, update & delete denied (403)
    r_xget = client.get(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(beta_admin))
    assert r_xget.status_code == 403
    assert r_xget.headers.get("cache-control") == "no-store"

    r_xput = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=_hdr(beta_admin),
        json={"expected_version": 2, "status": "QUEUED"},
    )
    assert r_xput.status_code == 403
    assert r_xput.headers.get("cache-control") == "no-store"

    r_xdel = client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(beta_admin))
    assert r_xdel.status_code == 403
    assert r_xdel.headers.get("cache-control") == "no-store"

    # Delete & non-resurrection (404)
    r_del = client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(alpha_admin))
    assert r_del.status_code == 200
    assert r_del.json()["deleted"] is True

    r_missing = client.get(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(alpha_admin))
    assert r_missing.status_code == 404
    assert r_missing.headers.get("cache-control") == "no-store"


def test_extra_field_and_bounds_rejected(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    alpha_admin: str = env["alpha_admin"]

    r_extra = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, "k-extra"),
        json={"entrypoint": "echo ok", "unexpected": True},
    )
    assert r_extra.status_code == 422

    r_mem = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, "k-mem"),
        json={"entrypoint": "echo ok", "memory_mb": 16},
    )
    assert r_mem.status_code == 422


def test_sse_stream_and_strict_block(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    alpha_admin: str = env["alpha_admin"]

    r_sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        headers=_hdr(alpha_admin, "k-f08-sse"),
        json={
            "runtime": "wasm",
            "policy_profile": "standard",
            "entrypoint": "stream-task",
        },
    )
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.headers["content-type"]
    assert "event: started" in r_sse.text
    assert "event: completed" in r_sse.text
    assert "R38-F08" in r_sse.text

    r_blocked = client.post(
        f"{ROUTE_PREFIX}/stream",
        headers=_hdr(alpha_admin, "k-f08-sse-blocked"),
        json={
            "runtime": "container",
            "policy_profile": "strict",
            "entrypoint": "bad-task",
            "requested_capabilities": ["ptrace"],
        },
    )
    assert r_blocked.status_code == 403
    assert r_blocked.headers.get("cache-control") == "no-store"


def test_policy_evaluator_and_repository_unit(tmp_path: Path) -> None:
    with pytest.raises(PolicyViolationError) as exc_info:
        evaluate_policy(
            policy_profile="strict",
            requested_capabilities=["PTRACE"],
        )
    assert exc_info.value.denied_capabilities == ["ptrace"]

    verdict_ro, denied_ro = evaluate_policy(
        policy_profile="readonly",
        requested_capabilities=["privileged_mount"],
    )
    assert verdict_ro == "DENIED"
    assert denied_ro == ["privileged_mount"]

    verdict_std, denied_std = evaluate_policy(
        policy_profile="standard",
        requested_capabilities=["host_network"],
    )
    assert verdict_std == "ALLOWED"
    assert denied_std == []

    repo = SandboxRunnerRepository(tmp_path / "unit_f08.sqlite3")
    try:
        req = SandboxRunCreateRequest(
            runtime="wasm",
            policy_profile="strict",
            entrypoint="hello-world",
        )
        rec, created = repo.create(
            tenant_id="tenant-unit",
            idempotency_key="u-1",
            payload=req,
        )
        assert created is True
        assert rec["policy_verdict"] == "ALLOWED"
        assert rec["exit_code"] == 0
        assert repo.get_by_id(rec["id"]) is not None
    finally:
        repo.close()
