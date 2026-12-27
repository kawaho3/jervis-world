"""Isolated regression tests for R38-F70 (Batch 14)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch14_f70_routes import (
    ROUTE_PREFIX as F70_PREFIX,
)
from openjarvis.server.batch14_f70_routes import (
    router as f70_router,
)

_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_client(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch14_f69_f70.sqlite")
    auth_repo = SQLiteAuthRepository(db_path)
    key_a = auth_repo.create_api_key(
        tenant_id="tenant_a", actor_id="actor_a", roles=["admin"]
    )
    key_b = auth_repo.create_api_key(
        tenant_id="tenant_b", actor_id="actor_b", roles=["admin"]
    )
    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = PlatformAuthGuard(auth_repo, signing_secret=_SECRET)
    app.include_router(f70_router)
    return TestClient(app), key_a, key_b


def test_f70_vpc_provider_plugin_mtls_and_sla(tmp_path: Path) -> None:
    client, key_a, key_b = _make_client(tmp_path)
    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}

    # Public egress or disabled mTLS rejected -> 400
    bad = client.post(
        F70_PREFIX,
        json={
            "plugin_name": "internal-trt",
            "adapter_type": "trt_llm",
            "vpc_endpoint_url": "https://trt.internal.vpc:8443",
            "mtls_enabled": False,
        },
        headers={**headers_a, "Idempotency-Key": "f70-bad"},
    )
    assert bad.status_code == 400

    # Valid VPC mTLS plugin onboarding (<15m SLA)
    ok = client.post(
        F70_PREFIX,
        json={
            "plugin_name": "internal-bedrock-vpc",
            "adapter_type": "bedrock_vpc",
            "vpc_endpoint_url": "https://bedrock.vpc.internal:443",
            "mtls_enabled": True,
            "onboard_minutes": 8.0,
        },
        headers={**headers_a, "Idempotency-Key": "f70-ok"},
    )
    assert ok.status_code == 201
    item = ok.json()["item"]
    assert item["onboard_sla_met"] is True
    assert item["mtls_enabled"] is True
    assert item["status"] == "active"

    # SSE stream, cross-tenant 404, delete
    sse = client.post(
        f"{F70_PREFIX}/stream",
        json={
            "plugin_name": "internal-tgi",
            "adapter_type": "tgi",
            "vpc_endpoint_url": "grpcs://tgi.vpc.internal:9443",
        },
        headers={**headers_a, "Idempotency-Key": "f70-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text

    rec_id = item["id"]
    assert client.get(f"{F70_PREFIX}/{rec_id}", headers=headers_b).status_code == 404
    assert client.delete(f"{F70_PREFIX}/{rec_id}", headers=headers_a).status_code == 200
    assert client.get(f"{F70_PREFIX}/{rec_id}", headers=headers_a).status_code == 404
