"""Integration tests for R38-F38 Standalone Web Application & Session Bootstrap."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch8.f38_web_workspace import (
    ACTIVE_ROUTES,
    EVENT_TYPE_F38,
    evaluate_lcp_sla,
)
from openjarvis.core.platform_auth import (
    PlatformAuthGuard,
    SQLiteAuthRepository,
)
from openjarvis.server.batch8_f38_routes import (
    ALIAS_PREFIX,
    BOOTSTRAP_PATH,
    ROUTE_PREFIX,
)
from openjarvis.server.batch8_f38_routes import router as f38_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch08_f38.db")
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
    app.include_router(f38_router)
    return TestClient(app), key_a, key_b


def test_evaluate_lcp_sla_boundary() -> None:
    assert evaluate_lcp_sla(1199.9) is True
    assert evaluate_lcp_sla(1200.0) is False
    assert evaluate_lcp_sla(1450.0) is False


def test_f38_auth_bootstrap_lifecycle_sla_idempotency_lock_tenant_and_sse(
    tmp_path: Path,
) -> None:
    client, key_a, key_b = _make_app(tmp_path)

    # Unauthenticated requests return 401 with Cache-Control: no-store
    unauth = client.get(ROUTE_PREFIX)
    assert unauth.status_code == 401
    assert unauth.headers.get("cache-control") == "no-store"

    unauth_boot = client.get(BOOTSTRAP_PATH)
    assert unauth_boot.status_code == 401
    assert unauth_boot.headers.get("cache-control") == "no-store"

    # Health check works on both primary and alias prefixes
    assert client.get(f"{ROUTE_PREFIX}/health").status_code == 200
    assert client.get(f"{ALIAS_PREFIX}/health").status_code == 200

    # Initial bootstrap before any saved session returns defaults
    boot_init = client.get(
        BOOTSTRAP_PATH,
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert boot_init.status_code == 200
    init_body = boot_init.json()
    assert init_body["tenant_id"] == "tenant-alpha"
    assert init_body["actor_id"] == "actor-a"
    assert init_body["standalone_mode"] is True
    assert init_body["routes"] == ACTIVE_ROUTES
    assert init_body["prefs"] == {}
    assert init_body["theme"] == "system"

    base_payload = {
        "active_route": "/router/policies",
        "theme": "dark",
        "prefs": {"sidebar_collapsed": True, "density": "compact"},
        "lcp_ms": 840.5,
        "metadata": {"viewport": "1440x900"},
    }
    headers_a = {
        "Authorization": f"Bearer {key_a}",
        "Idempotency-Key": "f38-k1",
    }

    # Invalid active_route returns 400 with Cache-Control: no-store
    bad_route = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "active_route": "/admin/secret"},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f38-bad-route",
        },
    )
    assert bad_route.status_code == 400
    assert bad_route.headers.get("cache-control") == "no-store"

    # Invalid theme returns 400 with Cache-Control: no-store
    bad_theme = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "theme": "solarized"},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f38-bad-theme",
        },
    )
    assert bad_theme.status_code == 400
    assert bad_theme.headers.get("cache-control") == "no-store"

    # Create valid session (201) -> LCP < 1200ms SLA met
    created = client.post(ROUTE_PREFIX, json=base_payload, headers=headers_a)
    assert created.status_code == 201
    body = created.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F38
    item = body["item"]
    item_id = item["id"]
    assert item["active_route"] == "/router/policies"
    assert item["theme"] == "dark"
    assert item["prefs"] == {"sidebar_collapsed": True, "density": "compact"}
    assert item["lcp_ms"] == 840.5
    assert item["sla_met"] is True

    # Bootstrap now returns latest saved prefs for tenant-alpha / actor-a
    boot_after = client.get(
        BOOTSTRAP_PATH,
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert boot_after.status_code == 200
    after_body = boot_after.json()
    assert after_body["prefs"] == {"sidebar_collapsed": True, "density": "compact"}
    assert after_body["active_route"] == "/router/policies"
    assert after_body["theme"] == "dark"
    assert after_body["session_id"] == item_id

    # Idempotent replay on alias prefix returns 200
    replay = client.post(ALIAS_PREFIX, json=base_payload, headers=headers_a)
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item_id

    # Idempotency conflict with different payload returns 409
    conflict = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "theme": "light"},
        headers=headers_a,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"

    # LCP >= 1200ms marks sla_met as False
    slow = client.post(
        f"{ALIAS_PREFIX}/execute",
        json={**base_payload, "lcp_ms": 1350.0},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f38-slow",
        },
    )
    assert slow.status_code == 201
    assert slow.json()["item"]["sla_met"] is False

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
        json={"expected_version": 9, "theme": "light"},
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert bad_ver.status_code == 409
    assert bad_ver.headers.get("cache-control") == "no-store"

    # Valid optimistic lock update increments version
    good_ver = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        json={
            "expected_version": 1,
            "active_route": "/settings",
            "theme": "light",
            "status": "idle",
        },
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert good_ver.status_code == 200
    updated_item = good_ver.json()["item"]
    assert updated_item["version"] == 2
    assert updated_item["active_route"] == "/settings"
    assert updated_item["theme"] == "light"
    assert updated_item["status"] == "idle"

    # SSE stream emits started and completed events
    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json=base_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f38-sse",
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
