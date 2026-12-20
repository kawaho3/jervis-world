"""Comprehensive pytest suite for Batch 14 (R38-F67 EU AI Act Evidence Pack)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch14_f67_routes import ALIAS_PREFIX, ROUTE_PREFIX, router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch14_f67.db")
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


def _valid_payload(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "model_id": "kestrel-chat-v2.4",
        "risk_tier": "limited",
        "template_version": "2026.2",
        "intended_purpose": "Enterprise support drafting with citations.",
        "training_data_summary": "Licensed corpus plus synthetic QA pairs.",
        "human_oversight_protocol": "Mandatory reviewer approval before send.",
        "dlp_incidents_blocked": 3,
        "risk_log_entries": 5,
    }
    base.update(overrides)
    return base


def test_f67_health_and_auth_enforcement(tmp_path: Path) -> None:
    client, _key_a, _key_b = _make_app(tmp_path)

    health = client.get(f"{ROUTE_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F67"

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


def test_f67_validation_and_valid_pack(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)

    bad_tier = client.post(
        ROUTE_PREFIX,
        json=_valid_payload(risk_tier="unacceptable"),
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f67-bad-tier",
        },
    )
    assert bad_tier.status_code == 400
    assert bad_tier.headers.get("cache-control") == "no-store"

    missing_field = client.post(
        ROUTE_PREFIX,
        json=_valid_payload(intended_purpose="   "),
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f67-missing-field",
        },
    )
    assert missing_field.status_code == 400
    assert missing_field.headers.get("cache-control") == "no-store"

    resp = client.post(
        ROUTE_PREFIX,
        json=_valid_payload(risk_tier="high"),
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f67-valid-1",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["created"] is True
    item = body["item"]
    assert item["model_id"] == "kestrel-chat-v2.4"
    assert item["risk_tier"] == "high"
    assert item["template_version"] == "2026.2"
    assert item["dlp_incidents_blocked"] == 3
    assert item["risk_log_entries"] == 5
    assert item["audit_fields_filled_pct"] == 100.0
    assert item["regulator_ready"] is True
    assert item["status"] == "regulator_ready"
    assert item["version"] == 1
    assert len(item["evidence_sha256"]) == 64
    int(item["evidence_sha256"], 16)
    assert len(item["payload_hash"]) == 64
    assert len(item["audit_checksum"]) == 64
    assert body["event"]["specversion"] == "1.0"


def test_f67_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)
    payload = _valid_payload()

    first = client.post(
        f"{ROUTE_PREFIX}/execute",
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f67-idem-1",
        },
    )
    assert first.status_code == 201
    item = first.json()["item"]

    replay = client.post(
        ROUTE_PREFIX,
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f67-idem-1",
        },
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item["id"]

    conflict = client.post(
        ROUTE_PREFIX,
        json=_valid_payload(risk_log_entries=12),
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f67-idem-1",
        },
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"


def test_f67_isolation_locking_stream_and_delete(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    created = client.post(
        ROUTE_PREFIX,
        json=_valid_payload(),
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f67-life-1",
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
        json={"expected_version": 9, "status": "superseded"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert stale.status_code == 409
    assert stale.headers.get("cache-control") == "no-store"

    updated = client.patch(
        f"{ROUTE_PREFIX}/{record_id}",
        json={"expected_version": 1, "status": "superseded"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert updated.status_code == 200
    assert updated.json()["item"]["version"] == 2
    assert updated.json()["item"]["status"] == "superseded"

    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json=_valid_payload(model_id="kestrel-stream-v1"),
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f67-sse-1",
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
