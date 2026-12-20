"""Comprehensive pytest suite for Batch 14 (R38-F68 SFT Dataset Curator)."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch14_f68_routes import ALIAS_PREFIX, ROUTE_PREFIX, router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch14_f68.db")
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
    app.include_router(router)
    return TestClient(app), key_a, key_b


def test_f68_health_and_auth_enforcement(tmp_path: Path) -> None:
    client, _key_a, _key_b = _make_app(tmp_path)

    health = client.get(f"{ROUTE_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F68"
    assert health.json()["mandatory_pii_scrub"] is True

    unauth = client.get(ROUTE_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    spoofed = client.get(
        ROUTE_PREFIX,
        headers={"x-tenant-id": "tenant-alpha", "x-actor-id": "actor-a"},
    )
    assert spoofed.status_code == 401
    assert spoofed.headers.get("cache-control") == "no-store"

    alias_unauth = client.get(ALIAS_PREFIX)
    assert alias_unauth.status_code == 401
    assert alias_unauth.headers.get("cache-control") == "no-store"


def test_f68_bypass_pii_scrub_rejected_and_curation_pipeline(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)

    bypass = client.post(
        ROUTE_PREFIX,
        json={
            "dataset_name": "support-sft-v1",
            "traces": [
                {
                    "prompt": "Hello",
                    "completion": "Hi there",
                    "feedback_score": 0.95,
                }
            ],
            "bypass_pii_scrub": True,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f68-bypass-1",
        },
    )
    assert bypass.status_code == 400
    assert bypass.headers.get("cache-control") == "no-store"
    assert (
        "Mandatory F45 PII scrub cannot be bypassed"
        in bypass.json()["detail"]["message"]
    )

    resp = client.post(
        ROUTE_PREFIX,
        json={
            "dataset_name": "support-sft-v1",
            "min_feedback_score": 0.8,
            "traces": [
                {
                    "prompt": "Email alice@example.com with SSN 123-45-6789",
                    "completion": "Use key sk-testkey1234567890 for access.",
                    "feedback_score": 0.95,
                },
                {
                    "prompt": "Email alice@example.com with SSN 123-45-6789",
                    "completion": "Use key sk-testkey1234567890 for access.",
                    "feedback_score": 0.90,
                },
                {
                    "prompt": "Low score prompt bob@example.com",
                    "completion": "Ignore this low-feedback row",
                    "feedback_score": 0.4,
                },
                {
                    "prompt": "How do I reset my password?",
                    "completion": "Click Forgot Password on the sign-in page.",
                    "feedback_score": 0.85,
                },
            ],
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f68-curate-ok",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["created"] is True
    item = body["item"]
    assert item["dataset_name"] == "support-sft-v1"
    assert item["source_trace_count"] == 4
    assert item["filtered_trace_count"] == 3
    assert item["deduped_row_count"] == 2
    assert item["pii_scrubbed_count"] >= 2
    assert item["speedup_factor"] >= 10.0
    assert item["status"] == "curated"
    assert item["version"] == 1
    assert len(item["payload_hash"]) == 64
    assert len(item["audit_checksum"]) == 64
    assert body["event"]["specversion"] == "1.0"

    jsonl = item["sft_jsonl"]
    assert "alice@example.com" not in jsonl
    assert "123-45-6789" not in jsonl
    assert "sk-testkey1234567890" not in jsonl
    assert "bob@example.com" not in jsonl
    assert "[REDACTED_PII]" in jsonl

    rows = [json.loads(line) for line in jsonl.splitlines()]
    assert len(rows) == 2
    assert rows[0]["messages"][0]["role"] == "user"
    assert rows[0]["messages"][1]["role"] == "assistant"


def test_f68_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)
    payload = {
        "dataset_name": "ops-sft-v1",
        "min_feedback_score": 0.8,
        "traces": [
            {
                "prompt": "Check service health",
                "completion": "All services are healthy.",
                "feedback_score": 0.9,
            }
        ],
    }
    first = client.post(
        f"{ROUTE_PREFIX}/execute",
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f68-idem-1",
        },
    )
    assert first.status_code == 201
    record_id = first.json()["item"]["id"]

    replay = client.post(
        ROUTE_PREFIX,
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f68-idem-1",
        },
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == record_id

    conflict_payload = dict(payload, dataset_name="ops-sft-v2")
    conflict = client.post(
        ROUTE_PREFIX,
        json=conflict_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f68-idem-1",
        },
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"


def test_f68_isolation_locking_stream_and_delete(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    created = client.post(
        ROUTE_PREFIX,
        json={
            "dataset_name": "life-sft-v1",
            "traces": [
                {
                    "prompt": "Summarize ticket #42",
                    "completion": "Resolved via restart.",
                    "feedback_score": 0.92,
                }
            ],
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f68-life-1",
        },
    )
    assert created.status_code == 201
    record_id = created.json()["item"]["id"]

    cross_get = client.get(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert cross_get.status_code == 404
    assert cross_get.headers.get("cache-control") == "no-store"

    cross_patch = client.patch(
        f"{ROUTE_PREFIX}/{record_id}",
        json={"expected_version": 1, "status": "exported"},
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert cross_patch.status_code == 404

    cross_delete = client.delete(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert cross_delete.status_code == 404

    list_b = client.get(
        f"{ROUTE_PREFIX}/items",
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert list_b.status_code == 200
    assert list_b.json()["count"] == 0

    stale = client.patch(
        f"{ROUTE_PREFIX}/{record_id}",
        json={"expected_version": 9, "status": "exported"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert stale.status_code == 409
    assert stale.headers.get("cache-control") == "no-store"

    updated = client.patch(
        f"{ROUTE_PREFIX}/{record_id}",
        json={"expected_version": 1, "status": "exported"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert updated.status_code == 200
    assert updated.json()["item"]["version"] == 2
    assert updated.json()["item"]["status"] == "exported"

    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json={
            "dataset_name": "sse-sft-v1",
            "traces": [
                {
                    "prompt": "Contact ops@example.com",
                    "completion": "Ticket escalated.",
                    "feedback_score": 0.99,
                }
            ],
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f68-sse-1",
        },
    )
    assert sse.status_code == 200
    assert "event: started" in sse.text
    assert "event: completed" in sse.text
    assert "ops@example.com" not in sse.text

    deleted = client.delete(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "id": record_id}

    after_get = client.get(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert after_get.status_code == 404

    after_delete = client.delete(
        f"{ROUTE_PREFIX}/{record_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert after_delete.status_code == 404
