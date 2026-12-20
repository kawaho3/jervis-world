"""Tests for R38-F17: Postgres/Object-Store Partitioning & Backup."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch4.f17_storage_partition import (
    EVENT_TYPE_F17,
    StoragePartitionRepository,
    compute_backup_manifest_hash,
    compute_partition_bucket,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch4_f17_routes import ALIAS_PREFIX, ROUTE_PREFIX, router


def _build_client(tmp_path: Path) -> tuple[TestClient, dict[str, str], dict[str, str]]:
    db_path = tmp_path / "f17_test.sqlite3"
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
    app.state.batch4_f17_repo = StoragePartitionRepository(db_path)
    app.include_router(router)

    client = TestClient(app)
    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}
    return client, headers_a, headers_b


def _sample_payload(
    *,
    object_store_uri: str = "s3://kestrel-backups/events/2026-12/p0.parquet",
    partition_key: str = "2026-12-01",
    bucket_count: int = 16,
) -> dict[str, Any]:
    return {
        "table_name": "telemetry_events",
        "partition_key": partition_key,
        "bucket_count": bucket_count,
        "time_range_label": "2026-12",
        "object_store_uri": object_store_uri,
        "estimated_rows": 250000,
        "retention_days": 90,
        "metadata": {"compression": "zstd"},
    }


def test_f17_unauthenticated_401_no_store(tmp_path: Path) -> None:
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


def test_f17_deterministic_bucket_and_manifest_hash(tmp_path: Path) -> None:
    client, headers_a, _ = _build_client(tmp_path)
    health = client.get(f"{ALIAS_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F17"

    payload = _sample_payload()
    expected_bucket = (
        int(
            hashlib.sha256(b"tenant-a:2026-12-01").hexdigest()[:8],
            16,
        )
        % 16
    )
    assert (
        compute_partition_bucket(
            tenant_id="tenant-a",
            partition_key="2026-12-01",
            bucket_count=16,
        )
        == expected_bucket
    )

    resp = client.post(
        f"{ROUTE_PREFIX}/execute",
        headers={**headers_a, "Idempotency-Key": "idem-f17-1"},
        json=payload,
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F17

    item = body["item"]
    assert item["status"] == "CATALOGED"
    assert item["partition_bucket"] == expected_bucket
    expected_manifest = compute_backup_manifest_hash(
        table_name=payload["table_name"],
        partition_bucket=expected_bucket,
        time_range_label=payload["time_range_label"],
        object_store_uri=payload["object_store_uri"],
        estimated_rows=payload["estimated_rows"],
    )
    assert item["backup_manifest_hash"] == expected_manifest
    assert len(item["audit_checksum"]) == 64


def test_f17_invalid_uri_scheme_400(tmp_path: Path) -> None:
    client, headers_a, _ = _build_client(tmp_path)
    bad = _sample_payload(object_store_uri="https://example.com/backup.tar")
    resp = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-bad-uri"},
        json=bad,
    )
    assert resp.status_code == 400
    assert resp.headers.get("cache-control") == "no-store"
    assert resp.json()["detail"]["code"] == "VALIDATION_ERROR"

    # Valid gs:// and az:// schemes succeed.
    for idx, uri in enumerate(
        (
            "gs://kestrel-backups/events/p1.parquet",
            "az://kestrel-backups/events/p2.parquet",
        )
    ):
        ok = client.post(
            ALIAS_PREFIX,
            headers={**headers_a, "Idempotency-Key": f"idem-valid-uri-{idx}"},
            json=_sample_payload(object_store_uri=uri),
        )
        assert ok.status_code == 201


def test_f17_idempotency_replay_and_conflict(tmp_path: Path) -> None:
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

    mutated = _sample_payload(partition_key="2026-12-02")
    conflict = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-same"},
        json=mutated,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"
    assert conflict.json()["detail"]["code"] == "IDEMPOTENCY_CONFLICT"


def test_f17_optimistic_lock_cross_tenant_stream_and_delete(tmp_path: Path) -> None:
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
            json={"expected_version": 1, "status": "BACKED_UP"},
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
        json={"expected_version": 1, "status": "BACKED_UP"},
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2
    assert upd.json()["item"]["status"] == "BACKED_UP"

    stale = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers=headers_a,
        json={"expected_version": 1, "status": "ARCHIVED"},
    )
    assert stale.status_code == 409
    assert stale.headers.get("cache-control") == "no-store"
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
    missing = client.get(f"{ROUTE_PREFIX}/{item_id}", headers=headers_a)
    assert missing.status_code == 404
    assert missing.headers.get("cache-control") == "no-store"
