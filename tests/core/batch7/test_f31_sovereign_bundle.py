"""Positive & negative integration tests for R38-F31 Sovereign Bundle."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch1._shared import Batch01ValidationError
from openjarvis.core.batch7.f31_sovereign_bundle import (
    EVENT_TYPE_F31,
    compute_reconcile_manifest_sha256,
    validate_egress_policy,
    validate_image_digests,
)
from openjarvis.core.platform_auth import (
    PlatformAuthGuard,
    SQLiteAuthRepository,
)
from openjarvis.server.batch7_f31_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
)
from openjarvis.server.batch7_f31_routes import router as f31_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"
DIGEST_API = f"registry.local/jervis-api@sha256:{'a' * 64}"
DIGEST_WORKER = f"registry.local/jervis-worker@sha256:{'b' * 64}"
DIGEST_DB = f"registry.local/postgres@sha256:{'c' * 64}"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch07_f31.db")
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
    app.include_router(f31_router)
    return TestClient(app), key_a, key_b


def test_digest_validation_egress_and_manifest_determinism() -> None:
    sha_1 = compute_reconcile_manifest_sha256(
        release_tag="v38.1.0",
        helm_chart_version="1.4.2",
        image_digests=[DIGEST_WORKER, DIGEST_API],
    )
    sha_2 = compute_reconcile_manifest_sha256(
        release_tag="v38.1.0",
        helm_chart_version="1.4.2",
        image_digests=[DIGEST_API, DIGEST_WORKER],
    )
    assert sha_1 == sha_2
    assert len(sha_1) == 64

    with pytest.raises(Batch01ValidationError):
        validate_image_digests(["registry.local/jervis-api:latest"])

    with pytest.raises(Batch01ValidationError):
        validate_egress_policy(air_gapped=True, allow_egress=True)


def test_f31_auth_lifecycle_digest_idempotency_lock_tenant_and_sse(
    tmp_path: Path,
) -> None:
    client, key_a, key_b = _make_app(tmp_path)

    # Unauthenticated request returns 401 with Cache-Control: no-store
    unauth = client.get(ROUTE_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    # Health check works on both primary and alias prefixes
    assert client.get(f"{ROUTE_PREFIX}/health").status_code == 200
    assert client.get(f"{ALIAS_PREFIX}/health").status_code == 200

    base_payload = {
        "release_tag": "v38.1.0-sovereign",
        "helm_chart_version": "1.4.2",
        "air_gapped": True,
        "allow_egress": False,
        "image_digests": [DIGEST_WORKER, DIGEST_API],
        "cold_boot_seconds": 62.5,
    }
    headers_a = {
        "Authorization": f"Bearer {key_a}",
        "Idempotency-Key": "f31-k1",
    }

    # Floating :latest tag rejected with 400 and Cache-Control: no-store
    bad_tag = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "image_digests": ["registry.local/app:latest"]},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f31-bad-tag",
        },
    )
    assert bad_tag.status_code == 400
    assert bad_tag.headers.get("cache-control") == "no-store"

    # Air-gapped bundle with allow_egress=True rejected with 400
    bad_egress = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "allow_egress": True},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f31-bad-egress",
        },
    )
    assert bad_egress.status_code == 400
    assert bad_egress.headers.get("cache-control") == "no-store"

    # Create bundle (201) -> deterministic manifest SHA-256 and < 90s SLA met
    created = client.post(ROUTE_PREFIX, json=base_payload, headers=headers_a)
    assert created.status_code == 201
    body = created.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F31
    item = body["item"]
    item_id = item["id"]
    expected_sha = compute_reconcile_manifest_sha256(
        release_tag="v38.1.0-sovereign",
        helm_chart_version="1.4.2",
        image_digests=[DIGEST_API, DIGEST_WORKER],
    )
    assert item["reconcile_manifest_sha256"] == expected_sha
    assert item["sla_met"] is True
    assert item["air_gapped"] is True

    # Idempotent replay on alias prefix returns 200
    replay = client.post(ALIAS_PREFIX, json=base_payload, headers=headers_a)
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item_id

    # Idempotency conflict with different payload returns 409
    conflict = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "cold_boot_seconds": 95.0},
        headers=headers_a,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"

    # Slow boot >= 90s marks sla_met=False
    slow_resp = client.post(
        f"{ALIAS_PREFIX}/execute",
        json={**base_payload, "cold_boot_seconds": 90.0},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f31-slow",
        },
    )
    assert slow_resp.status_code == 201
    assert slow_resp.json()["item"]["sla_met"] is False

    # Cross-tenant read denied with 403
    x_tenant = client.get(
        f"{ROUTE_PREFIX}/{item_id}",
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert x_tenant.status_code == 403
    assert x_tenant.headers.get("cache-control") == "no-store"

    # Optimistic lock conflict returns 409
    bad_ver = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        json={"expected_version": 9, "status": "archived"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert bad_ver.status_code == 409
    assert bad_ver.headers.get("cache-control") == "no-store"

    # Valid optimistic lock update recomputes manifest and increments version
    good_ver = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        json={
            "expected_version": 1,
            "image_digests": [DIGEST_DB, DIGEST_API, DIGEST_WORKER],
            "cold_boot_seconds": 102.0,
            "status": "deployed",
        },
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert good_ver.status_code == 200
    updated_item = good_ver.json()["item"]
    assert updated_item["version"] == 2
    assert updated_item["sla_met"] is False
    assert updated_item["status"] == "deployed"
    assert updated_item["reconcile_manifest_sha256"] != expected_sha

    # SSE stream emits started and completed events
    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json=base_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f31-sse",
        },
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
    assert deleted.json()["deleted"] is True

    missing = client.get(
        f"{ROUTE_PREFIX}/{item_id}",
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert missing.status_code == 404
    assert missing.headers.get("cache-control") == "no-store"
