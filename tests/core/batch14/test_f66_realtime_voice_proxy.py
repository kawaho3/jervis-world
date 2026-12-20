"""Comprehensive pytest suite for Batch 14 (R38-F66 Real-Time Voice Proxy)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch14_f66_routes import ALIAS_PREFIX, ROUTE_PREFIX, router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch14_f66.db")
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


def test_f66_health_and_auth_enforcement(tmp_path: Path) -> None:
    client, _key_a, _key_b = _make_app(tmp_path)

    health = client.get(f"{ROUTE_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F66"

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


def test_f66_ephemeral_ram_policy_and_low_jitter_session(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)

    violated = client.post(
        ROUTE_PREFIX,
        json={
            "tts_provider": "r02-kokoro",
            "stt_provider": "r10-whisper",
            "vad_threshold": 0.5,
            "proxy_jitter_ms": 18.5,
            "end_to_end_latency_ms": 180.0,
            "ephemeral_audio_ram_only": False,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f66-ram-bad-1",
        },
    )
    assert violated.status_code == 400
    assert violated.headers.get("cache-control") == "no-store"
    assert "Ephemeral audio RAM policy violated" in violated.json()["detail"]["message"]

    resp = client.post(
        ROUTE_PREFIX,
        json={
            "tts_provider": "r02-kokoro",
            "stt_provider": "r10-whisper",
            "vad_threshold": 0.5,
            "proxy_jitter_ms": 18.5,
            "end_to_end_latency_ms": 180.0,
            "ephemeral_audio_ram_only": True,
            "ws_dropped": False,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f66-low-jitter-1",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["created"] is True
    item = body["item"]
    assert item["tts_provider"] == "r02-kokoro"
    assert item["stt_provider"] == "r10-whisper"
    assert item["proxy_jitter_ms"] < 40.0
    assert item["end_to_end_latency_ms"] < 250.0
    assert item["jitter_sla_met"] is True
    assert item["bridge_sla_met"] is True
    assert item["ephemeral_audio_ram_only"] is True
    assert item["ws_dropped"] is False
    assert item["stateful_reconnect_used"] is False
    assert item["reconnect_token"] == ""
    assert item["status"] == "streaming"
    assert item["version"] == 1
    assert len(item["payload_hash"]) == 64
    assert len(item["audit_checksum"]) == 64
    assert body["event"]["specversion"] == "1.0"


def test_f66_ws_drop_reconnect_and_idempotency(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)
    payload = {
        "tts_provider": "r02-kokoro",
        "stt_provider": "r10-whisper",
        "vad_threshold": 0.6,
        "proxy_jitter_ms": 22.0,
        "end_to_end_latency_ms": 210.0,
        "ephemeral_audio_ram_only": True,
        "ws_dropped": True,
    }
    first = client.post(
        f"{ROUTE_PREFIX}/execute",
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f66-wsdrop-1",
        },
    )
    assert first.status_code == 201
    item = first.json()["item"]
    assert item["ws_dropped"] is True
    assert item["stateful_reconnect_used"] is True
    assert item["reconnect_token"].startswith("wsrec_")
    assert len(item["reconnect_token"]) > 6
    assert item["status"] == "reconnected"

    replay = client.post(
        ROUTE_PREFIX,
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f66-wsdrop-1",
        },
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item["id"]

    conflict_payload = dict(payload, proxy_jitter_ms=55.0)
    conflict = client.post(
        ROUTE_PREFIX,
        json=conflict_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f66-wsdrop-1",
        },
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"


def test_f66_isolation_locking_stream_and_delete(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    created = client.post(
        ROUTE_PREFIX,
        json={
            "tts_provider": "r02-kokoro",
            "stt_provider": "r10-whisper",
            "vad_threshold": 0.45,
            "proxy_jitter_ms": 15.0,
            "end_to_end_latency_ms": 160.0,
            "ephemeral_audio_ram_only": True,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f66-life-1",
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
        json={"expected_version": 1, "status": "archived"},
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
        json={"expected_version": 9, "status": "archived"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert stale.status_code == 409
    assert stale.headers.get("cache-control") == "no-store"

    updated = client.patch(
        f"{ROUTE_PREFIX}/{record_id}",
        json={"expected_version": 1, "status": "archived"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert updated.status_code == 200
    assert updated.json()["item"]["version"] == 2
    assert updated.json()["item"]["status"] == "archived"

    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json={
            "tts_provider": "r02-kokoro",
            "stt_provider": "r10-whisper",
            "vad_threshold": 0.5,
            "proxy_jitter_ms": 19.0,
            "end_to_end_latency_ms": 175.0,
            "ephemeral_audio_ram_only": True,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f66-sse-1",
        },
    )
    assert sse.status_code == 200
    assert "event: started" in sse.text
    assert "event: completed" in sse.text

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
