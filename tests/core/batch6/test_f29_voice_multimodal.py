"""Positive & negative integration tests for Batch 06 (R38-F29)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch6.f29_voice_multimodal import (
    EVENT_TYPE_F29,
    analyze_vad_frames,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch6_f29_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
)
from openjarvis.server.batch6_f29_routes import (
    router as f29_router,
)

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch06_f29.db")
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
    app.include_router(f29_router)
    return TestClient(app), key_a, key_b


def test_f29_vad_segmentation_and_ttfa_sla(tmp_path: Path) -> None:
    frames = [0.1, 0.6, 0.7, 0.2, 0.55, 0.8, 0.3, 0.9]
    assert analyze_vad_frames(frames, 0.5) == 3

    client, key_a, _ = _make_app(tmp_path)
    unauth = client.get(ROUTE_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    text = "Namaste world! " * 6
    expected_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    expected_chunks = max(1, (len(text.encode("utf-8")) + 63) // 64)

    payload_met = {
        "mode": "voice_command",
        "language_code": "hi-IN",
        "audio_codec": "opus_24k",
        "text_or_transcript": text,
        "energy_frames": frames,
        "vad_threshold": 0.5,
        "ttfa_ms": 145.0,
    }
    res_met = client.post(
        ROUTE_PREFIX,
        json=payload_met,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f29-k1"},
    )
    assert res_met.status_code == 201
    body = res_met.json()
    assert body["event"]["type"] == EVENT_TYPE_F29
    item = body["item"]
    assert item["vad_speech_segments"] == 3
    assert item["chunk_count"] == expected_chunks
    assert item["transcript_sha256"] == expected_sha
    assert item["sla_met"] is True

    payload_unmet = {**payload_met, "ttfa_ms": 250.0}
    res_unmet = client.post(
        ALIAS_PREFIX,
        json=payload_unmet,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f29-k2"},
    )
    assert res_unmet.status_code == 201
    assert res_unmet.json()["item"]["sla_met"] is False


def test_f29_validation_idempotency_locking_isolation_and_delete(
    tmp_path: Path,
) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    base_payload = {
        "mode": "duplex",
        "language_code": "en-US",
        "audio_codec": "pcm_16k",
        "text_or_transcript": "Turn on studio lights",
        "energy_frames": [0.2, 0.7, 0.65, 0.1],
        "vad_threshold": 0.5,
        "ttfa_ms": 110.0,
    }

    # Invalid codec returns 400
    bad_codec = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "audio_codec": "mp3_128k"},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f29-bad"},
    )
    assert bad_codec.status_code == 400
    assert bad_codec.headers.get("cache-control") == "no-store"

    headers_a = {"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f29-idem"}
    created = client.post(ROUTE_PREFIX, json=base_payload, headers=headers_a)
    assert created.status_code == 201
    item_id = created.json()["item"]["id"]

    # Idempotency replay returns 200
    replay = client.post(ROUTE_PREFIX, json=base_payload, headers=headers_a)
    assert replay.status_code == 200
    assert replay.json()["created"] is False

    # Idempotency conflict returns 409
    conflict = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "mode": "tts"},
        headers=headers_a,
    )
    assert conflict.status_code == 409

    # Optimistic lock update + stale version 409
    updated = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={"expected_version": 1, "audio_codec": "opus_48k", "status": "completed"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert updated.status_code == 200
    assert updated.json()["item"]["version"] == 2
    assert updated.json()["item"]["audio_codec"] == "opus_48k"

    stale = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={"expected_version": 1, "status": "archived"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert stale.status_code == 409

    # Cross-tenant read denied with 403
    cross = client.get(
        f"{ROUTE_PREFIX}/{item_id}",
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert cross.status_code == 403

    # SSE stream endpoint
    sse = client.post(
        f"{ALIAS_PREFIX}/stream",
        json=base_payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f29-sse"},
    )
    assert sse.status_code == 200
    assert "event: started" in sse.text
    assert "event: completed" in sse.text

    # Delete + 404 verification
    deleted = client.delete(
        f"{ROUTE_PREFIX}/{item_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert deleted.status_code == 200
    missing = client.get(
        f"{ROUTE_PREFIX}/{item_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert missing.status_code == 404
