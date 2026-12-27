"""Positive & negative integration tests for R38-F33 i18n & Compliance Pack."""

from __future__ import annotations

import gzip
import hashlib
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch1._shared import canonical_json
from openjarvis.core.batch7.f33_i18n_compliance import (
    EVENT_TYPE_F33,
    MAX_GZIP_SIZE_BYTES,
    compress_message_bundle,
    resolve_text_direction,
    validate_icu_braces,
)
from openjarvis.core.platform_auth import (
    PlatformAuthGuard,
    SQLiteAuthRepository,
)
from openjarvis.server.batch7_f33_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
)
from openjarvis.server.batch7_f33_routes import router as f33_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch07_f33.db")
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
    app.include_router(f33_router)
    return TestClient(app), key_a, key_b


def test_rtl_direction_icu_braces_and_gzip_compression() -> None:
    assert resolve_text_direction("ar-SA") == "rtl"
    assert resolve_text_direction("he") == "rtl"
    assert resolve_text_direction("fa_IR", "rtl") == "rtl"
    assert resolve_text_direction("ur-PK") == "rtl"
    assert resolve_text_direction("en-US") == "ltr"
    assert resolve_text_direction("de-DE", "ltr") == "ltr"

    msgs = {"greeting": "Hello {name}", "count": "{n, plural, one {#} other {#}}"}
    assert validate_icu_braces(msgs) == msgs
    _, size_bytes, sha256_hex, sla_met = compress_message_bundle(msgs)
    expected_gz = gzip.compress(canonical_json(msgs).encode("utf-8"))
    assert size_bytes == len(expected_gz)
    assert size_bytes < MAX_GZIP_SIZE_BYTES
    assert sha256_hex == hashlib.sha256(expected_gz).hexdigest()
    assert sla_met is True


def test_f33_auth_rtl_icu_gzip_idempotency_lock_tenant_sse_and_delete(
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
        "locale_code": "ar-AE",
        "text_direction": "rtl",
        "compliance_region": "EU_GDPR",
        "messages": {
            "welcome": "مرحبا {name}",
            "items": "{count, plural, one {عنصر واحد} other {# عناصر}}",
        },
    }
    headers_a = {
        "Authorization": f"Bearer {key_a}",
        "Idempotency-Key": "f33-k1",
    }

    # RTL locale with mismatched 'ltr' direction returns 400
    rtl_mismatch = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "text_direction": "ltr"},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f33-rtl-bad",
        },
    )
    assert rtl_mismatch.status_code == 400
    assert rtl_mismatch.headers.get("cache-control") == "no-store"

    # Unbalanced ICU braces return 400 with Cache-Control: no-store
    bad_icu = client.post(
        ROUTE_PREFIX,
        json={
            **base_payload,
            "messages": {"broken": "Hello {name"},
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f33-icu-bad",
        },
    )
    assert bad_icu.status_code == 400
    assert bad_icu.headers.get("cache-control") == "no-store"

    # Create item (201) -> RTL validated, real gzip size < 15360 SLA met
    created = client.post(ROUTE_PREFIX, json=base_payload, headers=headers_a)
    assert created.status_code == 201
    body = created.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F33
    item = body["item"]
    item_id = item["id"]
    assert item["text_direction"] == "rtl"
    assert item["compliance_region"] == "EU_GDPR"
    assert 0 < item["gzip_size_bytes"] < MAX_GZIP_SIZE_BYTES
    assert item["sla_met"] is True

    # Idempotent replay on alias prefix returns 200
    replay = client.post(ALIAS_PREFIX, json=base_payload, headers=headers_a)
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item_id

    # Idempotency conflict with different payload returns 409
    conflict = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "compliance_region": "IN_DPDP"},
        headers=headers_a,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"

    # Auto-derive RTL for Hebrew locale on execute endpoint
    he_resp = client.post(
        f"{ALIAS_PREFIX}/execute",
        json={
            "locale_code": "he-IL",
            "compliance_region": "US_CCPA",
            "messages": {"hello": "שלום {user}"},
        },
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f33-he",
        },
    )
    assert he_resp.status_code == 201
    assert he_resp.json()["item"]["text_direction"] == "rtl"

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

    # Valid optimistic lock update updates region, messages, and version
    good_ver = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        json={
            "expected_version": 1,
            "compliance_region": "APAC_PDPA",
            "messages": {"welcome": "أهلا {name}"},
            "status": "draft",
        },
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert good_ver.status_code == 200
    updated_item = good_ver.json()["item"]
    assert updated_item["version"] == 2
    assert updated_item["compliance_region"] == "APAC_PDPA"
    assert updated_item["status"] == "draft"
    assert updated_item["sla_met"] is True

    # SSE stream emits started and completed events
    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json=base_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f33-sse",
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
