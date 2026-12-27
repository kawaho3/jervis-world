"""Tests for R38-F51: Live Model Pricing & Benchmark Sync."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch11.f51_model_pricing_sync import (
    EVENT_TYPE_F51,
    ModelPricingSyncRepository,
    assign_fallback_tier,
    compute_pareto_rank,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch11_f51_routes import ALIAS_PREFIX, ROUTE_PREFIX, router

SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _build_app(tmp_path: Path) -> tuple[FastAPI, SQLiteAuthRepository]:
    db_path = tmp_path / "f51_test.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(auth_repo, signing_secret=SIGNING_SECRET)
    repo = ModelPricingSyncRepository(str(db_path))

    app = FastAPI()
    app.state.platform_auth_guard = guard
    app.state.platform_db_path = str(db_path)
    app.state.batch11_f51_repo = repo
    app.include_router(router)
    return app, auth_repo


def _headers(api_key: str, idem: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {api_key}"}
    if idem is not None:
        headers["Idempotency-Key"] = idem
    return headers


def test_pareto_rank_and_fallback_tier_math() -> None:
    rank = compute_pareto_rank(
        quality_score=0.9,
        input_cost_per_1m=1.0,
        output_cost_per_1m=3.0,
        latency_p50_ms=200.0,
    )
    assert rank == 11.25
    assert assign_fallback_tier(input_cost_per_1m=0.5, output_cost_per_1m=1.0) == (
        "economy"
    )
    assert assign_fallback_tier(input_cost_per_1m=3.0, output_cost_per_1m=9.0) == (
        "balanced"
    )
    assert assign_fallback_tier(input_cost_per_1m=10.0, output_cost_per_1m=30.0) == (
        "frontier"
    )


def test_health_and_auth_no_store_fail_closed(tmp_path: Path) -> None:
    app, auth_repo = _build_app(tmp_path)
    client = TestClient(app)

    for prefix in (ROUTE_PREFIX, ALIAS_PREFIX):
        resp = client.get(f"{prefix}/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["feature"] == "R38-F51"
        assert body["event_type"] == EVENT_TYPE_F51

    # Raw spoofed headers without valid key must fail closed with no-store.
    unauth = client.get(
        ROUTE_PREFIX,
        headers={"x-tenant-id": "spoof-tenant", "x-actor-id": "spoof-admin"},
    )
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    # Reader cannot write.
    reader_key = auth_repo.create_api_key(
        tenant_id="tenant-a", actor_id="reader-1", roles=("reader",)
    )
    forbidden = client.post(
        ROUTE_PREFIX,
        headers=_headers(reader_key, "idem-reader"),
        json={
            "provider": "openai",
            "model_id": "gpt-4o-mini",
            "input_cost_per_1m": 0.15,
            "output_cost_per_1m": 0.6,
            "latency_p50_ms": 180.0,
            "quality_score": 0.85,
        },
    )
    assert forbidden.status_code == 403
    assert forbidden.headers.get("cache-control") == "no-store"
    auth_repo.close()


def test_crud_idempotency_rank_stream_and_isolation(tmp_path: Path) -> None:
    app, auth_repo = _build_app(tmp_path)
    client = TestClient(app)

    key_a = auth_repo.create_api_key(
        tenant_id="tenant-a", actor_id="writer-a", roles=("writer",)
    )
    key_b = auth_repo.create_api_key(
        tenant_id="tenant-b", actor_id="writer-b", roles=("writer",)
    )

    eco_payload = {
        "provider": "google",
        "model_id": "gemini-flash",
        "input_cost_per_1m": 0.1,
        "output_cost_per_1m": 0.4,
        "cached_input_cost_per_1m": 0.025,
        "latency_p50_ms": 150.0,
        "quality_score": 0.88,
    }
    frontier_payload = {
        "provider": "anthropic",
        "model_id": "claude-opus",
        "input_cost_per_1m": 15.0,
        "output_cost_per_1m": 75.0,
        "latency_p50_ms": 600.0,
        "quality_score": 0.96,
    }

    # Create on primary route and replay idempotently.
    r1 = client.post(
        ROUTE_PREFIX, headers=_headers(key_a, "idem-eco"), json=eco_payload
    )
    assert r1.status_code == 201
    data1 = r1.json()
    assert data1["created"] is True
    assert data1["event"]["type"] == EVENT_TYPE_F51
    eco_id = data1["item"]["id"]
    assert data1["item"]["fallback_tier"] == "economy"

    r1_dup = client.post(
        ALIAS_PREFIX, headers=_headers(key_a, "idem-eco"), json=eco_payload
    )
    assert r1_dup.status_code == 200
    assert r1_dup.json()["created"] is False

    # Same idempotency key with different payload -> 409 conflict.
    r1_conflict = client.post(
        ROUTE_PREFIX, headers=_headers(key_a, "idem-eco"), json=frontier_payload
    )
    assert r1_conflict.status_code == 409
    assert r1_conflict.headers.get("cache-control") == "no-store"

    # Second model via /execute on alias prefix.
    r2 = client.post(
        f"{ALIAS_PREFIX}/execute",
        headers=_headers(key_a, "idem-frontier"),
        json=frontier_payload,
    )
    assert r2.status_code == 201
    assert r2.json()["item"]["fallback_tier"] == "frontier"

    # Cross-tenant read/update/delete denied.
    assert (
        client.get(f"{ROUTE_PREFIX}/{eco_id}", headers=_headers(key_b)).status_code
        == 403
    )
    assert (
        client.put(
            f"{ROUTE_PREFIX}/{eco_id}",
            headers=_headers(key_b),
            json={"expected_version": 1, "status": "stale"},
        ).status_code
        == 403
    )
    assert (
        client.delete(f"{ROUTE_PREFIX}/{eco_id}", headers=_headers(key_b)).status_code
        == 403
    )

    # Rank endpoint: Pareto sorted, tenant-scoped, unknown model fallback.
    rank_ok = client.post(
        f"{ROUTE_PREFIX}/rank",
        headers=_headers(key_a),
        json={"model_id": "claude-opus"},
    )
    assert rank_ok.status_code == 200
    rank_body = rank_ok.json()
    assert rank_body["matched"] is True
    assert rank_body["fallback_used"] is False
    assert rank_body["models"][0]["model_id"] == "gemini-flash"
    assert (
        rank_body["models"][0]["pareto_rank"] > (rank_body["models"][1]["pareto_rank"])
    )

    rank_unknown = client.post(
        f"{ALIAS_PREFIX}/rank",
        headers=_headers(key_a),
        json={"model_id": "unknown-model-xyz"},
    )
    assert rank_unknown.status_code == 200
    unknown_body = rank_unknown.json()
    assert unknown_body["matched"] is False
    assert unknown_body["fallback_used"] is True
    assert unknown_body["fallback_tier"] == "economy"
    assert unknown_body["recommended_model"]["model_id"] == "gemini-flash"

    # SSE stream endpoint.
    stream_resp = client.post(
        f"{ROUTE_PREFIX}/stream",
        headers=_headers(key_a, "idem-stream"),
        json={
            "provider": "openai",
            "model_id": "gpt-4o",
            "input_cost_per_1m": 2.5,
            "output_cost_per_1m": 10.0,
            "latency_p50_ms": 300.0,
            "quality_score": 0.92,
        },
    )
    assert stream_resp.status_code == 200
    assert "text/event-stream" in stream_resp.headers["content-type"]
    assert "event: started" in stream_resp.text
    assert "event: completed" in stream_resp.text

    # Optimistic-lock update & conflict.
    upd = client.put(
        f"{ROUTE_PREFIX}/items/{eco_id}",
        headers=_headers(key_a),
        json={"expected_version": 1, "status": "stale"},
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2
    assert upd.json()["item"]["status"] == "stale"

    stale_upd = client.put(
        f"{ROUTE_PREFIX}/{eco_id}",
        headers=_headers(key_a),
        json={"expected_version": 1, "status": "deprecated"},
    )
    assert stale_upd.status_code == 409

    # Delete & verify 404.
    deleted = client.delete(f"{ALIAS_PREFIX}/items/{eco_id}", headers=_headers(key_a))
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert (
        client.get(f"{ROUTE_PREFIX}/{eco_id}", headers=_headers(key_a)).status_code
        == 404
    )
    auth_repo.close()
