"""Tests for R38-F23: R37 Embedded Analytics & Executive Dashboards."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch1._shared import Batch01ValidationError
from openjarvis.core.batch5.f23_embedded_analytics import (
    EVENT_TYPE_F23,
    EmbeddedAnalyticsRepository,
    verify_embed_token,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch5_f23_routes import ALIAS_PREFIX, ROUTE_PREFIX, router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _build_client(tmp_path: Path) -> tuple[TestClient, dict[str, str], dict[str, str]]:
    db_path = tmp_path / "f23_test.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(
        auth_repo,
        signing_secret=TEST_SIGNING_SECRET,
    )
    key_a = auth_repo.create_api_key(
        tenant_id="tenant-a",
        actor_id="alice",
        roles=("writer",),
    )
    key_b = auth_repo.create_api_key(
        tenant_id="tenant-b",
        actor_id="bob",
        roles=("writer",),
    )

    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.state.batch5_f23_repo = EmbeddedAnalyticsRepository(str(db_path))
    app.include_router(router)

    client = TestClient(app)
    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}
    return client, headers_a, headers_b


def _sample_payload() -> dict[str, Any]:
    return {
        "dashboard_id": "exec-kpi-q4",
        "report_title": "Executive Weekly KPI Digest",
        "cron_expression": "0 8 * * 1",
        "token_ttl_seconds": 300,
        "widget_render_p95_ms": 182.5,
        "metadata": {"format": "pdf", "region": "us-east-1"},
    }


def test_f23_unauthenticated_401_no_store(tmp_path: Path) -> None:
    client, _, _ = _build_client(tmp_path)
    resp = client.get(ROUTE_PREFIX)
    assert resp.status_code == 401
    assert resp.headers.get("cache-control") == "no-store"

    spoof = client.get(
        f"{ALIAS_PREFIX}/items",
        headers={
            "x-tenant-id": "tenant-a",
            "x-actor-id": "admin",
            "x-actor-roles": "admin",
        },
    )
    assert spoof.status_code == 401
    assert spoof.headers.get("cache-control") == "no-store"


def test_f23_signed_embed_token_and_hmac_verify(tmp_path: Path) -> None:
    client, headers_a, _ = _build_client(tmp_path)
    health = client.get(f"{ALIAS_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F23"

    create = client.post(
        f"{ROUTE_PREFIX}/execute",
        headers={**headers_a, "Idempotency-Key": "idem-token-1"},
        json=_sample_payload(),
    )
    assert create.status_code == 201
    body = create.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F23

    item = body["item"]
    assert item["sla_met"] is True
    token = item["embed_token"]
    assert len(token.split(".")) == 3

    claims = verify_embed_token(
        token,
        signing_secret=TEST_SIGNING_SECRET,
        expected_tenant_id="tenant-a",
        expected_dashboard_id="exec-kpi-q4",
    )
    assert claims["jti"] == item["embed_token_jti"]
    assert claims["exp"] - claims["iat"] == 300

    tampered = f"{token[:-2]}aa" if not token.endswith("aa") else f"{token[:-2]}bb"
    with pytest.raises(Batch01ValidationError, match="signature"):
        verify_embed_token(tampered, signing_secret=TEST_SIGNING_SECRET)

    with pytest.raises(Batch01ValidationError, match="expired"):
        verify_embed_token(
            token,
            signing_secret=TEST_SIGNING_SECRET,
            now=claims["exp"] + 10,
        )


def test_f23_bad_cron_invalid_ttl_and_sla_breach(tmp_path: Path) -> None:
    client, headers_a, _ = _build_client(tmp_path)

    bad_cron = _sample_payload()
    bad_cron["cron_expression"] = "0 8 *"
    resp_cron = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-bad-cron"},
        json=bad_cron,
    )
    assert resp_cron.status_code == 400
    assert resp_cron.headers.get("cache-control") == "no-store"
    assert resp_cron.json()["detail"]["code"] == "VALIDATION_ERROR"

    low_ttl = _sample_payload()
    low_ttl["token_ttl_seconds"] = 30
    resp_low = client.post(
        ALIAS_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-low-ttl"},
        json=low_ttl,
    )
    assert resp_low.status_code == 400
    assert resp_low.headers.get("cache-control") == "no-store"

    high_ttl = _sample_payload()
    high_ttl["token_ttl_seconds"] = 901
    resp_high = client.post(
        ALIAS_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-high-ttl"},
        json=high_ttl,
    )
    assert resp_high.status_code == 400
    assert resp_high.headers.get("cache-control") == "no-store"

    slow = _sample_payload()
    slow["widget_render_p95_ms"] = 250.0
    resp_slow = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-sla-breach"},
        json=slow,
    )
    assert resp_slow.status_code == 201
    assert resp_slow.json()["item"]["sla_met"] is False
    assert resp_slow.json()["item"]["status"] == "degraded"


def test_f23_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    client, headers_a, _ = _build_client(tmp_path)
    payload = _sample_payload()

    first = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-same"},
        json=payload,
    )
    assert first.status_code == 201
    assert first.json()["created"] is True

    replay = client.post(
        f"{ALIAS_PREFIX}/execute",
        headers={**headers_a, "Idempotency-Key": "idem-same"},
        json=payload,
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == first.json()["item"]["id"]

    mutated = _sample_payload()
    mutated["report_title"] = "Executive Monthly KPI Digest"
    conflict = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-same"},
        json=mutated,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"
    assert conflict.json()["detail"]["code"] == "IDEMPOTENCY_CONFLICT"


def test_f23_optimistic_lock_cross_tenant_stream_and_delete(tmp_path: Path) -> None:
    client, headers_a, headers_b = _build_client(tmp_path)

    create = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-lifecycle"},
        json=_sample_payload(),
    )
    assert create.status_code == 201
    item_id = create.json()["item"]["id"]

    assert client.get(f"{ROUTE_PREFIX}/{item_id}", headers=headers_b).status_code == 403
    assert (
        client.put(
            f"{ROUTE_PREFIX}/{item_id}",
            headers=headers_b,
            json={"expected_version": 1, "status": "paused"},
        ).status_code
        == 403
    )
    assert (
        client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=headers_b).status_code == 403
    )

    upd = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers=headers_a,
        json={
            "expected_version": 1,
            "cron_expression": "30 9 * * 1-5",
            "rotate_token": True,
        },
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2
    assert upd.json()["item"]["cron_expression"] == "30 9 * * 1-5"
    assert "embed_token" in upd.json()["item"]

    stale = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers=headers_a,
        json={"expected_version": 1, "status": "paused"},
    )
    assert stale.status_code == 409
    assert stale.headers.get("cache-control") == "no-store"
    assert stale.json()["detail"]["code"] == "VERSION_CONFLICT"

    stream = client.post(
        f"{ROUTE_PREFIX}/stream",
        headers={**headers_a, "Idempotency-Key": "idem-stream-1"},
        json=_sample_payload(),
    )
    assert stream.status_code == 200
    assert "text/event-stream" in stream.headers.get("content-type", "")
    assert "event: started" in stream.text
    assert "event: completed" in stream.text

    deleted = client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=headers_a)
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "id": item_id}
    assert client.get(f"{ROUTE_PREFIX}/{item_id}", headers=headers_a).status_code == 404
