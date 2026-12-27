"""Isolated regression tests for R38-F45 (Batch 09)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch9_f45_routes import ROUTE_PREFIX as F45_PREFIX
from openjarvis.server.batch9_f45_routes import router as f45_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch09_main.db")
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
    app.include_router(f45_router)
    return TestClient(app), key_a, key_b


def test_f45_pii_scrub_aes_gcm_vault_and_rehydrate(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F45_PREFIX).status_code == 401

    raw = "Patient SSN 123-45-6789 email alice@patient.org support@public.org"
    created = client.post(
        F45_PREFIX,
        json={"text": raw, "domain_allowlist": ["public.org"]},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f45-k1"},
    )
    assert created.status_code == 201
    item = created.json()["item"]
    assert "123-45-6789" not in item["scrubbed_text"]
    assert "alice@patient.org" not in item["scrubbed_text"]
    assert "support@public.org" in item["scrubbed_text"]
    assert item["redacted_count"] == 2
    assert item["sla_met"] is True
    item_id = item["id"]

    # Re-hydrate back to original PII for authorized tenant
    rehydrated = client.post(
        f"{F45_PREFIX}/{item_id}/rehydrate",
        json={"tokenized_text": f"Summary: {item['scrubbed_text']}"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert rehydrated.status_code == 200
    assert "123-45-6789" in rehydrated.json()["rehydrated_text"]
    assert "alice@patient.org" in rehydrated.json()["rehydrated_text"]

    # Cross-tenant rehydrate denied 403
    assert (
        client.post(
            f"{F45_PREFIX}/{item_id}/rehydrate",
            json={"tokenized_text": item["scrubbed_text"]},
            headers={"Authorization": f"Bearer {key_b}"},
        ).status_code
        == 403
    )

    # SSE stream
    sse = client.post(
        f"{F45_PREFIX}/stream",
        json={"text": "Call 555-234-5678"},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f45-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text
