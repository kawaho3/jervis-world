"""Positive & negative integration tests for Batch 02 R38-F07 OpenAI proxy routes."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch2.f07_openai_proxy import (
    ENTITY_F07,
    EVENT_TYPE_F07,
    OpenAIProxyRepository,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch2_f07_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
)
from openjarvis.server.batch2_f07_routes import (
    router as f07_router,
)


def _hdr(
    api_key: str,
    idem: str | None = None,
    traceparent: str | None = None,
) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {api_key}"}
    if idem is not None:
        headers["Idempotency-Key"] = idem
    if traceparent is not None:
        headers["traceparent"] = traceparent
    return headers


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, Any]:
    db_path = tmp_path / "batch2_f07.sqlite3"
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
    app.include_router(f07_router)

    client = TestClient(app)
    return {
        "app": app,
        "client": client,
        "alpha_admin": alpha_admin,
        "alpha_writer": alpha_writer,
        "alpha_reader": alpha_reader,
        "beta_admin": beta_admin,
    }


def test_health_on_primary_and_alias(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    for prefix in (ROUTE_PREFIX, ALIAS_PREFIX):
        resp = client.get(f"{prefix}/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["feature"] == "R38-F07"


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


def test_f07_crud_idempotency_optimistic_lock_and_tenant_isolation(
    env: dict[str, Any],
) -> None:
    client: TestClient = env["client"]
    alpha_admin: str = env["alpha_admin"]
    alpha_reader: str = env["alpha_reader"]
    alpha_writer: str = env["alpha_writer"]
    beta_admin: str = env["beta_admin"]

    payload = {
        "model": "gpt-4o-mini",
        "messages": [{"role": "user", "content": "Summarize OTel tracing."}],
        "temperature": 0.2,
        "max_tokens": 128,
    }

    # Reader denied on write (403)
    r_denied = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_reader, "k-f07-denied"),
        json=payload,
    )
    assert r_denied.status_code == 403
    assert r_denied.headers.get("cache-control") == "no-store"

    # Missing Idempotency-Key rejected (400)
    r_no_idem = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_writer),
        json=payload,
    )
    assert r_no_idem.status_code == 400
    assert r_no_idem.headers.get("cache-control") == "no-store"

    # Create (201)
    r1 = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_writer, "k-f07-1"),
        json=payload,
    )
    assert r1.status_code == 201
    data = r1.json()
    item = data["item"]
    item_id = item["id"]
    assert item["status"] == "COMPLETED"
    assert len(item["trace_id"]) == 32
    assert len(item["span_id"]) == 16
    assert data["completion"]["object"] == "chat.completion"
    assert data["completion"]["id"] == f"chatcmpl-{item_id}"
    assert data["event"]["specversion"] == "1.0"
    assert data["event"]["type"] == EVENT_TYPE_F07
    assert r1.headers.get("traceparent") == data["completion"]["traceparent"]

    # Idempotent replay (200)
    r2 = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_writer, "k-f07-1"),
        json=payload,
    )
    assert r2.status_code == 200
    assert r2.json()["created"] is False
    assert r2.json()["item"]["id"] == item_id

    # Idempotency conflict with different payload (409)
    r_conf = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_writer, "k-f07-1"),
        json={
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Different prompt"}],
        },
    )
    assert r_conf.status_code == 409
    assert r_conf.headers.get("cache-control") == "no-store"

    # List returns only caller tenant's items
    r_list_alpha = client.get(ROUTE_PREFIX, headers=_hdr(alpha_reader))
    assert r_list_alpha.status_code == 200
    assert r_list_alpha.json()["count"] == 1

    r_list_beta = client.get(ROUTE_PREFIX, headers=_hdr(beta_admin))
    assert r_list_beta.status_code == 200
    assert r_list_beta.json()["count"] == 0

    # Optimistic lock conflict (409) and valid update (200)
    r_bad_ver = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=_hdr(alpha_admin),
        json={"expected_version": 99, "status": "ARCHIVED"},
    )
    assert r_bad_ver.status_code == 409
    assert r_bad_ver.headers.get("cache-control") == "no-store"

    r_upd = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=_hdr(alpha_admin),
        json={"expected_version": 1, "status": "ARCHIVED"},
    )
    assert r_upd.status_code == 200
    assert r_upd.json()["item"]["version"] == 2
    assert r_upd.json()["item"]["status"] == "ARCHIVED"

    # Cross-tenant read, update, and delete denied (403)
    r_x_get = client.get(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(beta_admin))
    assert r_x_get.status_code == 403
    assert r_x_get.headers.get("cache-control") == "no-store"

    r_x_put = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=_hdr(beta_admin),
        json={"expected_version": 2, "status": "COMPLETED"},
    )
    assert r_x_put.status_code == 403
    assert r_x_put.headers.get("cache-control") == "no-store"

    r_x_del = client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(beta_admin))
    assert r_x_del.status_code == 403
    assert r_x_del.headers.get("cache-control") == "no-store"

    # Delete & non-resurrection (404)
    r_del = client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(alpha_admin))
    assert r_del.status_code == 200
    assert r_del.json() == {"deleted": True, "id": item_id}

    r_gone = client.get(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(alpha_admin))
    assert r_gone.status_code == 404
    assert r_gone.headers.get("cache-control") == "no-store"

    r_gone_put = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=_hdr(alpha_admin),
        json={"expected_version": 2, "status": "COMPLETED"},
    )
    assert r_gone_put.status_code == 404
    assert r_gone_put.headers.get("cache-control") == "no-store"

    r_gone_del = client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=_hdr(alpha_admin))
    assert r_gone_del.status_code == 404
    assert r_gone_del.headers.get("cache-control") == "no-store"


def test_w3c_traceparent_propagation_and_validation(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    alpha_admin: str = env["alpha_admin"]

    incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    parent_span_id = "00f067aa0ba902b7"
    incoming_tp = f"00-{incoming_trace_id}-{parent_span_id}-01"

    # Propagation from body traceparent
    r_body = client.post(
        ALIAS_PREFIX,
        headers=_hdr(alpha_admin, "k-f07-tp-body"),
        json={
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "Trace test body"}],
            "traceparent": incoming_tp,
        },
    )
    assert r_body.status_code == 201
    item_body = r_body.json()["item"]
    assert item_body["trace_id"] == incoming_trace_id
    assert len(item_body["span_id"]) == 16
    assert item_body["span_id"] != parent_span_id
    assert r_body.headers["traceparent"].startswith(f"00-{incoming_trace_id}-")

    # Propagation from HTTP traceparent header
    r_hdr = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, "k-f07-tp-hdr", traceparent=incoming_tp),
        json={
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "Trace test header"}],
        },
    )
    assert r_hdr.status_code == 201
    item_hdr = r_hdr.json()["item"]
    assert item_hdr["trace_id"] == incoming_trace_id
    assert item_hdr["span_id"] != parent_span_id

    # Malformed traceparent rejected (400)
    r_bad_tp = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, "k-f07-tp-bad"),
        json={
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "Bad traceparent"}],
            "traceparent": "invalid-traceparent",
        },
    )
    assert r_bad_tp.status_code == 400
    assert r_bad_tp.headers.get("cache-control") == "no-store"

    # All-zero trace_id rejected (400)
    r_zero_tp = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, "k-f07-tp-zero"),
        json={
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "Zero traceparent"}],
            "traceparent": f"00-{'0' * 32}-{parent_span_id}-01",
        },
    )
    assert r_zero_tp.status_code == 400
    assert r_zero_tp.headers.get("cache-control") == "no-store"


def test_degraded_circuit_breaker_and_sse_stream(env: dict[str, Any]) -> None:
    app: FastAPI = env["app"]
    client: TestClient = env["client"]
    alpha_admin: str = env["alpha_admin"]

    repo = OpenAIProxyRepository(app.state.platform_db_path)
    app.state.batch2_f07_repo = repo
    for _ in range(5):
        repo.breaker.record_failure("tenant-alpha")

    # Degraded tenant with allow_offline_fallback=False fails closed (400)
    r_no_fb = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, "k-f07-no-fb"),
        json={
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "No fallback"}],
            "allow_offline_fallback": False,
        },
    )
    assert r_no_fb.status_code == 400
    assert r_no_fb.headers.get("cache-control") == "no-store"

    # Degraded tenant with allow_offline_fallback=True uses fallback
    r_fb = client.post(
        ROUTE_PREFIX,
        headers=_hdr(alpha_admin, "k-f07-fb"),
        json={
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "Use fallback"}],
            "allow_offline_fallback": True,
        },
    )
    assert r_fb.status_code == 201
    fb_item = r_fb.json()["item"]
    assert fb_item["status"] == "DEGRADED"
    assert fb_item["degraded_fallback_used"] == 1
    assert fb_item["model"] == "local-ollama/qwen2.5:7b-instruct"

    # Recover breaker and verify SSE stream endpoint
    repo.breaker.record_success("tenant-alpha")
    r_sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        headers=_hdr(alpha_admin, "k-f07-sse"),
        json={
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "Stream response"}],
        },
    )
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.headers["content-type"]
    assert r_sse.headers.get("traceparent", "").startswith("00-")
    assert "event: started" in r_sse.text
    assert "event: delta" in r_sse.text
    assert "event: completed" in r_sse.text


@pytest.mark.parametrize(("incoming", "expected"), [("00", "00"), ("81", "01")])
def test_trace_sampling_survives_replay_across_json_and_sse(env, incoming, expected):
    client = env["client"]
    actor = env["alpha_writer"]
    trace_id = "a" * 32
    parent = "b" * 16
    payload = {"model": "fixture", "messages": [{"role": "user", "content": "hello"}]}
    headers = _hdr(actor, "same", f"00-{trace_id}-{parent}-{incoming}")
    first = client.post(ROUTE_PREFIX, headers=headers, json=payload)
    assert first.status_code == 201
    traceparent = first.headers["traceparent"]
    version, actual_trace, child, flags = traceparent.split("-")
    assert (version, actual_trace, flags) == ("00", trace_id, expected)
    assert child != parent
    assert first.json()["completion"]["traceparent"] == traceparent

    env["app"].state.batch2_f07_repo = OpenAIProxyRepository(
        env["app"].state.platform_db_path
    )
    replay = client.post(
        f"{ALIAS_PREFIX}/stream", headers=_hdr(actor, "same"), json=payload
    )
    assert replay.status_code == 200
    assert replay.headers["traceparent"] == traceparent
    assert first.json()["item"]["id"] in replay.text


def test_keyless_proxy_streams_do_not_share_dispatch_identity(env):
    client = env["client"]
    headers = _hdr(env["alpha_writer"])
    url = f"{ROUTE_PREFIX}/stream"
    payload = {"model": "fixture", "messages": [{"role": "user", "content": "one"}]}
    first = client.post(url, headers=headers, json=payload)
    second = client.post(url, headers=headers, json=payload)
    third = client.post(url, headers=headers, json={**payload, "model": "other"})
    assert [first.status_code, second.status_code, third.status_code] == [200, 200, 200]
    traceparents = {r.headers["traceparent"] for r in (first, second, third)}
    assert len(traceparents) == 3


def test_legacy_proxy_table_is_upgraded_without_changing_prior_trace(env):
    client = env["client"]
    headers = _hdr(env["alpha_writer"], "existing")
    payload = {"model": "fixture", "messages": [{"role": "user", "content": "test"}]}
    first = client.post(ROUTE_PREFIX, headers=headers, json=payload)
    assert first.status_code == 201
    expected = first.headers["traceparent"]
    assert expected.endswith("-01")
    db = env["app"].state.platform_db_path
    with sqlite3.connect(db) as conn:
        conn.execute(f"ALTER TABLE {ENTITY_F07} DROP COLUMN trace_flags")
    for _ in range(2):
        env["app"].state.batch2_f07_repo = OpenAIProxyRepository(db)
        replay = client.post(ROUTE_PREFIX, headers=headers, json=payload)
        assert replay.status_code == 200
        assert replay.headers["traceparent"] == expected
        assert replay.json()["item"]["trace_flags"] == "01"
