"""Tests for R38-F52: Speculative & Shadow Canary Routing."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch11.f52_shadow_canary_routing import (
    EVENT_TYPE_F52,
    MAX_SAMPLE_RATE,
    ShadowCanaryRoutingRepository,
    compute_bayesian_win_prob,
    compute_promotion_verdict,
    is_overhead_sla_compliant,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch11_f52_routes import ALIAS_PREFIX, ROUTE_PREFIX, router

SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _build_client(tmp_path: Path) -> tuple[TestClient, str, str, str]:
    db_path = tmp_path / "f52_test.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(auth_repo, signing_secret=SIGNING_SECRET)
    repo = ShadowCanaryRoutingRepository(str(db_path))

    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.state.batch11_f52_repo = repo
    app.include_router(router)

    writer_key = auth_repo.create_api_key(
        tenant_id="tenant-a",
        actor_id="actor-writer",
        roles=("writer",),
    )
    reader_key = auth_repo.create_api_key(
        tenant_id="tenant-a",
        actor_id="actor-reader",
        roles=("reader",),
    )
    other_tenant_key = auth_repo.create_api_key(
        tenant_id="tenant-b",
        actor_id="actor-b",
        roles=("writer",),
    )
    return TestClient(app), writer_key, reader_key, other_tenant_key


def _sample_payload(**overrides: object) -> dict[str, object]:
    body: dict[str, object] = {
        "baseline_model": "model-base-v1",
        "canary_model": "model-canary-v2",
        "sample_rate": 0.03,
        "baseline_score": 0.80,
        "canary_score": 0.92,
        "sample_size": 1000,
        "overhead_pct": 0.45,
        "metadata": {"experiment": "exp-01"},
    }
    body.update(overrides)
    return body


def test_bayesian_win_prob_and_verdict() -> None:
    promote_prob = compute_bayesian_win_prob(0.80, 0.92, 1000)
    assert promote_prob >= 0.95
    assert compute_promotion_verdict(promote_prob) == "promote"

    hold_prob = compute_bayesian_win_prob(0.80, 0.81, 100)
    assert 0.5 <= hold_prob < 0.95
    assert compute_promotion_verdict(hold_prob) == "hold"

    reject_prob = compute_bayesian_win_prob(0.80, 0.65, 100)
    assert reject_prob < 0.5
    assert compute_promotion_verdict(reject_prob) == "reject"

    assert is_overhead_sla_compliant(0.99) is True
    assert is_overhead_sla_compliant(1.0) is False


def test_auth_required_and_role_enforcement(tmp_path: Path) -> None:
    client, _writer_key, reader_key, _other_key = _build_client(tmp_path)

    unauth = client.get(f"{ROUTE_PREFIX}/items")
    assert unauth.status_code == 401
    assert unauth.headers["cache-control"] == "no-store"

    # Raw spoofed headers must never bypass authentication.
    spoof = client.get(
        f"{ROUTE_PREFIX}/items",
        headers={"X-Tenant-Id": "tenant-a", "X-Actor-Id": "admin"},
    )
    assert spoof.status_code == 401
    assert spoof.headers["cache-control"] == "no-store"

    forbidden = client.post(
        ROUTE_PREFIX,
        headers={
            "Authorization": f"Bearer {reader_key}",
            "Idempotency-Key": "idem-role",
        },
        json=_sample_payload(),
    )
    assert forbidden.status_code == 403
    assert forbidden.headers["cache-control"] == "no-store"


def test_sample_rate_cap_returns_400(tmp_path: Path) -> None:
    client, writer_key, _reader_key, _other_key = _build_client(tmp_path)
    headers = {
        "Authorization": f"Bearer {writer_key}",
        "Idempotency-Key": "idem-cap",
    }

    too_high = client.post(
        ROUTE_PREFIX,
        headers=headers,
        json=_sample_payload(sample_rate=0.06),
    )
    assert too_high.status_code == 400
    assert too_high.headers["cache-control"] == "no-store"

    zero_rate = client.post(
        ROUTE_PREFIX,
        headers=headers,
        json=_sample_payload(sample_rate=0.0),
    )
    assert zero_rate.status_code == 400
    assert zero_rate.headers["cache-control"] == "no-store"

    exact_cap = client.post(
        ROUTE_PREFIX,
        headers=headers,
        json=_sample_payload(sample_rate=MAX_SAMPLE_RATE),
    )
    assert exact_cap.status_code == 201


def test_crud_idempotency_tenant_isolation_and_alias(tmp_path: Path) -> None:
    client, writer_key, reader_key, other_key = _build_client(tmp_path)

    health = client.get(f"{ROUTE_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F52"

    alias_health = client.get(f"{ALIAS_PREFIX}/health")
    assert alias_health.status_code == 200
    assert alias_health.json()["feature"] == "R38-F52"

    headers = {
        "Authorization": f"Bearer {writer_key}",
        "Idempotency-Key": "idem-001",
    }
    created = client.post(ROUTE_PREFIX, headers=headers, json=_sample_payload())
    assert created.status_code == 201
    data = created.json()
    assert data["created"] is True
    assert data["event"]["type"] == EVENT_TYPE_F52
    item = data["item"]
    assert item["promotion_verdict"] == "promote"
    assert item["overhead_sla_met"] is True
    item_id = item["id"]

    replay = client.post(ROUTE_PREFIX, headers=headers, json=_sample_payload())
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item_id

    conflict = client.post(
        ROUTE_PREFIX,
        headers=headers,
        json=_sample_payload(canary_score=0.50),
    )
    assert conflict.status_code == 409
    assert conflict.headers["cache-control"] == "no-store"

    # Cross-tenant isolation on GET/PUT/DELETE.
    other_headers = {"Authorization": f"Bearer {other_key}"}
    assert client.get(
        f"{ALIAS_PREFIX}/{item_id}", headers=other_headers
    ).status_code == (403)
    assert (
        client.put(
            f"{ROUTE_PREFIX}/items/{item_id}",
            headers=other_headers,
            json={"expected_version": 1, "status": "promoted"},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"{ROUTE_PREFIX}/{item_id}",
            headers=other_headers,
        ).status_code
        == 403
    )

    # Reader can list and read on alias prefix.
    read_headers = {"Authorization": f"Bearer {reader_key}"}
    listing = client.get(f"{ALIAS_PREFIX}/items", headers=read_headers)
    assert listing.status_code == 200
    assert listing.json()["count"] == 1

    fetched = client.get(f"{ALIAS_PREFIX}/items/{item_id}", headers=read_headers)
    assert fetched.status_code == 200
    assert fetched.json()["item"]["id"] == item_id

    # Optimistic-lock PUT and version conflict.
    updated = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers={"Authorization": f"Bearer {writer_key}"},
        json={"expected_version": 1, "status": "promoted"},
    )
    assert updated.status_code == 200
    assert updated.json()["item"]["version"] == 2
    assert updated.json()["item"]["status"] == "promoted"

    stale = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers={"Authorization": f"Bearer {writer_key}"},
        json={"expected_version": 1, "status": "archived"},
    )
    assert stale.status_code == 409

    # DELETE and confirm 404.
    deleted = client.delete(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers={"Authorization": f"Bearer {writer_key}"},
    )
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "id": item_id}
    assert (
        client.get(f"{ROUTE_PREFIX}/{item_id}", headers=read_headers).status_code == 404
    )


def test_sse_stream_endpoint(tmp_path: Path) -> None:
    client, writer_key, _reader_key, _other_key = _build_client(tmp_path)
    resp = client.post(
        f"{ROUTE_PREFIX}/stream",
        headers={
            "Authorization": f"Bearer {writer_key}",
            "Idempotency-Key": "idem-stream-1",
        },
        json=_sample_payload(overhead_pct=1.25),
    )
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/event-stream")
    assert "event: started" in resp.text
    assert "event: completed" in resp.text
    assert '"overhead_sla_met": false' in resp.text
