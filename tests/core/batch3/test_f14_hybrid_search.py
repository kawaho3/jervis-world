"""Tests for R38-F14: R24 Hybrid Lexical-Vector Search Adapter."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch3.f14_hybrid_search import (
    EVENT_TYPE_F14,
    HybridSearchRepository,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch3_f14_routes import ALIAS_PREFIX, ROUTE_PREFIX, router


def _build_client(tmp_path: Path) -> tuple[TestClient, dict[str, str], dict[str, str]]:
    db_path = tmp_path / "f14_test.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(
        auth_repo,
        signing_secret="test-signing-secret-must-be-32-chars-minimum",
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
    app.state.batch3_f14_repo = HybridSearchRepository(db_path)
    app.include_router(router)

    client = TestClient(app)
    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}
    return client, headers_a, headers_b


def _sample_payload() -> dict[str, Any]:
    return {
        "corpus_name": "eng-docs",
        "query_text": "hybrid lexical vector search",
        "query_embedding": [1.0, 0.0, 0.0],
        "rrf_k": 60,
        "top_k": 3,
        "lexical_weight": 1.0,
        "vector_weight": 1.0,
        "documents": [
            {
                "doc_id": "doc-hybrid",
                "text": "hybrid lexical vector search with reciprocal rank fusion",
                "embedding": [0.95, 0.05, 0.0],
            },
            {
                "doc_id": "doc-vector",
                "text": "semantic embeddings and dense retrieval pipelines",
                "embedding": [0.9, 0.1, 0.0],
            },
            {
                "doc_id": "doc-lexical",
                "text": "hybrid bm25 lexical scoring without vectors",
                "embedding": [0.0, 1.0, 0.0],
            },
            {
                "doc_id": "doc-noise",
                "text": "quarterly accounting ledger summary",
                "embedding": [0.0, 0.0, 1.0],
            },
        ],
    }


def test_f14_unauthenticated_401_no_store(tmp_path: Path) -> None:
    client, _, _ = _build_client(tmp_path)
    resp = client.get(ROUTE_PREFIX)
    assert resp.status_code == 401
    assert resp.headers.get("cache-control") == "no-store"

    # Spoofed identity headers must never bypass authentication.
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


def test_f14_bm25_cosine_rrf_ranking_and_cloudevent(tmp_path: Path) -> None:
    client, headers_a, _ = _build_client(tmp_path)
    health = client.get(f"{ALIAS_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F14"

    resp = client.post(
        f"{ROUTE_PREFIX}/execute",
        headers={**headers_a, "Idempotency-Key": "idem-rank-1"},
        json=_sample_payload(),
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F14

    item = body["item"]
    assert item["status"] == "SYNCED"
    assert item["result_count"] == 3
    assert len(item["checkpoint_cursor"]) == 64

    results = item["results"]
    assert [r["doc_id"] for r in results] == [
        "doc-hybrid",
        "doc-lexical",
        "doc-vector",
    ]
    assert results[0]["lexical_rank"] == 1
    assert results[0]["vector_rank"] == 1
    assert results[0]["bm25_score"] > results[2]["bm25_score"]
    assert results[0]["cosine_score"] > results[1]["cosine_score"]
    assert results[0]["rrf_score"] > results[1]["rrf_score"] >= results[2]["rrf_score"]
    expected_top_rrf = round(1.0 / (60 + 1) + 1.0 / (60 + 1), 8)
    assert results[0]["rrf_score"] == expected_top_rrf


def test_f14_vector_dimension_mismatch_400(tmp_path: Path) -> None:
    client, headers_a, _ = _build_client(tmp_path)
    payload = _sample_payload()
    payload["documents"][0]["embedding"] = [1.0, 0.0]

    resp = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-mismatch"},
        json=payload,
    )
    assert resp.status_code == 400
    assert resp.headers.get("cache-control") == "no-store"
    assert resp.json()["detail"]["code"] == "VALIDATION_ERROR"


def test_f14_idempotency_replay_and_conflict(tmp_path: Path) -> None:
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
    mutated["query_text"] = "different query text"
    conflict = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-same"},
        json=mutated,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"
    assert conflict.json()["detail"]["code"] == "IDEMPOTENCY_CONFLICT"


def test_f14_optimistic_lock_cross_tenant_stream_and_delete(tmp_path: Path) -> None:
    client, headers_a, headers_b = _build_client(tmp_path)

    create = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-lifecycle"},
        json=_sample_payload(),
    )
    assert create.status_code == 201
    item_id = create.json()["item"]["id"]

    # Cross-tenant isolation: read, update, delete all 403.
    assert client.get(f"{ROUTE_PREFIX}/{item_id}", headers=headers_b).status_code == 403
    assert (
        client.put(
            f"{ROUTE_PREFIX}/{item_id}",
            headers=headers_b,
            json={"expected_version": 1, "status": "COMPLETED"},
        ).status_code
        == 403
    )
    assert (
        client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=headers_b).status_code == 403
    )

    # Optimistic lock update: v1 -> v2 succeeds, stale v1 -> 409.
    upd = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers=headers_a,
        json={"expected_version": 1, "status": "COMPLETED"},
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2

    stale = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers=headers_a,
        json={"expected_version": 1, "status": "STALE"},
    )
    assert stale.status_code == 409
    assert stale.json()["detail"]["code"] == "VERSION_CONFLICT"

    # SSE stream endpoint.
    stream = client.post(
        f"{ROUTE_PREFIX}/stream",
        headers={**headers_a, "Idempotency-Key": "idem-stream-1"},
        json=_sample_payload(),
    )
    assert stream.status_code == 200
    assert "text/event-stream" in stream.headers.get("content-type", "")
    assert "event: started" in stream.text
    assert "event: completed" in stream.text

    # Delete and verify 404.
    deleted = client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=headers_a)
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "id": item_id}
    assert client.get(f"{ROUTE_PREFIX}/{item_id}", headers=headers_a).status_code == 404


def test_lexical_fallback_does_not_return_documents_with_no_match(tmp_path):
    client, headers, _ = _build_client(tmp_path)
    repo = client.app.state.batch3_f14_repo
    repo.set_tenant_degraded("tenant-a", True)
    payload = _sample_payload()
    payload["top_k"] = 4
    response = client.post(
        f"{ROUTE_PREFIX}/execute",
        headers={**headers, "Idempotency-Key": "fallback-only"},
        json=payload,
    )
    assert response.status_code == 201
    item = response.json()["item"]
    assert item["status"] == "DEGRADED"
    assert [row["doc_id"] for row in item["results"]] == ["doc-hybrid", "doc-lexical"]
    assert all(row["vector_rank"] is None for row in item["results"])

    empty = client.post(
        f"{ROUTE_PREFIX}/execute",
        headers={**headers, "Idempotency-Key": "no-matches"},
        json={**payload, "query_text": "unfindable"},
    )
    assert empty.status_code == 201
    assert empty.json()["item"]["results"] == []


def test_no_query_embedding_does_not_produce_vector_ranks(tmp_path):
    client, headers, _ = _build_client(tmp_path)
    payload = _sample_payload()
    payload.pop("query_embedding")
    response = client.post(
        f"{ROUTE_PREFIX}/execute",
        headers={**headers, "Idempotency-Key": "no-vectors"},
        json=payload,
    )
    assert response.status_code == 201
    rows = response.json()["item"]["results"]
    assert [row["doc_id"] for row in rows] == ["doc-hybrid", "doc-lexical"]
    assert all(row["vector_rank"] is None for row in rows)
    assert rows[0]["rrf_score"] == pytest.approx(1 / 61)


@pytest.mark.parametrize("scale", [1e308, 1e-308])
def test_cosine_extreme_finite_vectors_have_stable_http_results(tmp_path, scale):
    client, headers, _ = _build_client(tmp_path)
    payload = {
        "query_text": "unfindable",
        "query_embedding": [scale, scale],
        "documents": [
            {"doc_id": "match", "text": "one", "embedding": [scale, scale]},
            {"doc_id": "opposite", "text": "two", "embedding": [-scale, -scale]},
            {"doc_id": "zero", "text": "three", "embedding": [0, 0]},
            {"doc_id": "missing", "text": "four"},
        ],
    }
    response = client.post(
        f"{ROUTE_PREFIX}/execute",
        headers={**headers, "Idempotency-Key": "extreme-vector"},
        json=payload,
    )
    assert response.status_code == 201
    rows = response.json()["item"]["results"]
    assert [row["doc_id"] for row in rows] == ["match"]
    assert rows[0]["cosine_score"] == pytest.approx(1.0)
    assert rows[0]["lexical_rank"] is None
