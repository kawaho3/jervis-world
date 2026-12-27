"""Comprehensive pytest suite for Batch 15 (R38-F73 Air-Gapped K8s Suite)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch15_f73_routes import ALIAS_PREFIX, ROUTE_PREFIX, router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch15_f73.db")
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


def test_f73_health_and_auth_enforcement(tmp_path: Path) -> None:
    client, _key_a, _key_b = _make_app(tmp_path)

    health = client.get(f"{ROUTE_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F73"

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


def test_f73_fips_airgap_policy_and_clean_deploy(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)

    no_fips = client.post(
        ROUTE_PREFIX,
        json={
            "cluster_name": "sov-cluster-01",
            "helm_chart_version": "1.15.0",
            "fips_mode": False,
            "air_gapped_zero_egress": True,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f73-no-fips-1",
        },
    )
    assert no_fips.status_code == 400
    assert no_fips.headers.get("cache-control") == "no-store"
    assert (
        "FIPS and air-gap zero egress required" in no_fips.json()["detail"]["message"]
    )

    no_airgap = client.post(
        ROUTE_PREFIX,
        json={
            "cluster_name": "sov-cluster-01",
            "helm_chart_version": "1.15.0",
            "fips_mode": True,
            "air_gapped_zero_egress": False,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f73-no-airgap-1",
        },
    )
    assert no_airgap.status_code == 400
    assert no_airgap.headers.get("cache-control") == "no-store"
    assert (
        "FIPS and air-gap zero egress required" in no_airgap.json()["detail"]["message"]
    )

    resp = client.post(
        ROUTE_PREFIX,
        json={
            "cluster_name": "sov-cluster-01",
            "helm_chart_version": "1.15.0",
            "fips_mode": True,
            "air_gapped_zero_egress": True,
            "offline_deploy_minutes": 12.5,
            "cve_critical_count": 0,
            "sbom_slsa_signed": True,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f73-clean-deploy-1",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["created"] is True
    item = body["item"]
    expected_sha = hashlib.sha256(
        b"sov-cluster-01:1.15.0:r38+vllm+redis+clickhouse+r22"
    ).hexdigest()
    assert item["cluster_name"] == "sov-cluster-01"
    assert item["helm_chart_version"] == "1.15.0"
    assert item["helm_chart_sha256"] == expected_sha
    assert item["fips_mode"] is True
    assert item["air_gapped_zero_egress"] is True
    assert item["offline_deploy_minutes"] == 12.5
    assert item["deploy_sla_met"] is True
    assert item["cve_critical_count"] == 0
    assert item["sbom_slsa_signed"] is True
    assert item["status"] == "deployed_airgapped"
    assert item["version"] == 1
    assert len(item["payload_hash"]) == 64
    assert len(item["audit_checksum"]) == 64
    assert body["event"]["specversion"] == "1.0"


def test_f73_cve_blocked_and_idempotency(tmp_path: Path) -> None:
    client, key_a, _key_b = _make_app(tmp_path)
    payload = {
        "cluster_name": "sov-cluster-cve",
        "helm_chart_version": "1.15.1",
        "fips_mode": True,
        "air_gapped_zero_egress": True,
        "offline_deploy_minutes": 14.0,
        "cve_critical_count": 2,
        "sbom_slsa_signed": True,
    }
    first = client.post(
        f"{ROUTE_PREFIX}/execute",
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f73-cve-1",
        },
    )
    assert first.status_code == 201
    item = first.json()["item"]
    assert item["cve_critical_count"] == 2
    assert item["status"] == "cve_blocked"
    assert item["deploy_sla_met"] is True

    unsigned = client.post(
        ROUTE_PREFIX,
        json={
            "cluster_name": "sov-cluster-unsigned",
            "helm_chart_version": "1.15.1",
            "fips_mode": True,
            "air_gapped_zero_egress": True,
            "offline_deploy_minutes": 25.0,
            "cve_critical_count": 0,
            "sbom_slsa_signed": False,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f73-unsigned-1",
        },
    )
    assert unsigned.status_code == 201
    unsigned_item = unsigned.json()["item"]
    assert unsigned_item["status"] == "cve_blocked"
    assert unsigned_item["deploy_sla_met"] is False

    replay = client.post(
        ROUTE_PREFIX,
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f73-cve-1",
        },
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item["id"]

    conflict_payload = dict(payload, offline_deploy_minutes=19.5)
    conflict = client.post(
        ROUTE_PREFIX,
        json=conflict_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f73-cve-1",
        },
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"


def test_f73_isolation_locking_stream_and_delete(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    created = client.post(
        ROUTE_PREFIX,
        json={
            "cluster_name": "sov-cluster-life",
            "helm_chart_version": "1.15.0",
            "fips_mode": True,
            "air_gapped_zero_egress": True,
            "offline_deploy_minutes": 11.0,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f73-life-1",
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
            "cluster_name": "sov-cluster-sse",
            "helm_chart_version": "1.15.0",
            "fips_mode": True,
            "air_gapped_zero_egress": True,
            "offline_deploy_minutes": 10.5,
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f73-sse-1",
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
