"""Isolated regression tests for R38-F55 (Batch 11)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch11_f55_routes import ROUTE_PREFIX as F55_PREFIX
from openjarvis.server.batch11_f55_routes import router as f55_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch11_main.db")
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
    app.include_router(f55_router)
    return TestClient(app), key_a, key_b


def test_f55_multimodal_normalizer_chunking_and_zero_raw_media(
    tmp_path: Path,
) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F55_PREFIX).status_code == 401

    bad = client.post(
        F55_PREFIX,
        json={
            "modality": "hologram",
            "source_mime": "application/octet-stream",
            "size_bytes": 1024,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f55-bad"},
    )
    assert bad.status_code == 400

    secret_bytes = "RAW_CONFIDENTIAL_MEDIA_SAMPLE_XYZ"
    created = client.post(
        F55_PREFIX,
        json={
            "modality": "pdf",
            "source_mime": "application/pdf",
            "size_bytes": 10 * 1024 * 1024,
            "media_sample_text": secret_bytes,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f55-pdf"},
    )
    assert created.status_code == 201
    item = created.json()["item"]
    assert item["chunk_count"] == 3
    assert item["target_adapter"] == "R34"
    assert item["temp_purged"] is True
    assert secret_bytes not in str(item)

    assert (
        client.get(
            f"{F55_PREFIX}/{item['id']}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )
    assert (
        client.put(
            f"{F55_PREFIX}/{item['id']}",
            json={"expected_version": 9, "status": "archived"},
            headers={"Authorization": f"Bearer {key_a}"},
        ).status_code
        == 409
    )

    sse = client.post(
        f"{F55_PREFIX}/stream",
        json={
            "modality": "vision",
            "source_mime": "image/png",
            "size_bytes": 250000,
        },
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f55-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text
