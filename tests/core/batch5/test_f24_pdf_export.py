"""Positive & negative integration tests for R38-F24 PDF Export."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path
from unittest.mock import MagicMock

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch5.f24_pdf_export import (
    EVENT_TYPE_F24,
    serialize_deterministic_html,
)
from openjarvis.core.platform_auth import (
    PlatformAuthGuard,
    SQLiteAuthRepository,
)
from openjarvis.server.app import create_app
from openjarvis.server.batch5_f24_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
)
from openjarvis.server.batch5_f24_routes import router as f24_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(
    tmp_path: Path, *, production_router: bool = False
) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch05_f24.db")
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(auth_repo, signing_secret=TEST_SIGNING_SECRET)
    key_a = auth_repo.create_api_key(
        tenant_id="tenant-alpha", actor_id="actor-a", roles=["admin"]
    )
    key_b = auth_repo.create_api_key(
        tenant_id="tenant-beta", actor_id="actor-b", roles=["admin"]
    )
    app = create_app(MagicMock(), "test-model") if production_router else FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    if not production_router:
        app.include_router(f24_router)
    return TestClient(app), key_a, key_b


def test_deterministic_html_sha256_and_xss_escaping() -> None:
    sections = [
        {
            "heading": "<script>alert(1)</script>Summary",
            "body": 'Safe & <img src=x onerror="evil()"> text',
        }
    ]
    res_1 = serialize_deterministic_html(
        template_name="exec-report",
        brand_theme="kestrel-dark",
        export_format="pdf_a",
        sections=sections,
    )
    res_2 = serialize_deterministic_html(
        template_name="exec-report",
        brand_theme="kestrel-dark",
        export_format="pdf_a",
        sections=sections,
    )
    assert res_1["canonical_html"] == res_2["canonical_html"]
    assert res_1["deterministic_html_sha256"] == res_2["deterministic_html_sha256"]
    expected_sha = hashlib.sha256(res_1["canonical_html"].encode("utf-8")).hexdigest()
    assert res_1["deterministic_html_sha256"] == expected_sha
    assert "<script>" not in res_1["canonical_html"]
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in res_1["canonical_html"]
    assert "onerror=" not in res_1["canonical_html"] or (
        "&lt;img src=x onerror=" in res_1["canonical_html"]
    )
    assert res_1["ast_sections_count"] == 1


def test_f24_auth_lifecycle_idempotency_lock_tenant_and_sse(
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

    payload = {
        "template_name": "board-pack",
        "brand_theme": "kestrel-light",
        "export_format": "pdf_a",
        "sections": [
            {"heading": "Overview", "body": "Q4 KPIs & margins"},
            {"heading": "Risks", "body": "<b>None</b> critical"},
        ],
        "render_latency_ms": 350.0,
    }
    headers_a = {
        "Authorization": f"Bearer {key_a}",
        "Idempotency-Key": "f24-k1",
    }
    created = client.post(ROUTE_PREFIX, json=payload, headers=headers_a)
    assert created.status_code == 201
    body = created.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F24
    item = body["item"]
    item_id = item["id"]
    assert item["sla_met"] is False
    assert item["ast_sections_count"] == 2
    assert item["job_state"] == "FALLBACK"
    assert "&lt;b&gt;None&lt;/b&gt;" in item["payload"]["rendered_html"]

    # Idempotent replay returns 200 with identical digest
    replay = client.post(ALIAS_PREFIX, json=payload, headers=headers_a)
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert (
        replay.json()["item"]["deterministic_html_sha256"]
        == item["deterministic_html_sha256"]
    )

    # Idempotency conflict with different payload returns 409
    conflict = client.post(
        ROUTE_PREFIX,
        json={**payload, "brand_theme": "kestrel-dark"},
        headers=headers_a,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"

    # Client timing cannot claim PDF/A SLA success or set measured duration.
    slow = client.post(
        f"{ALIAS_PREFIX}/execute",
        json={**payload, "render_latency_ms": 950.0},
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f24-slow",
        },
    )
    assert slow.status_code == 201
    assert slow.json()["item"]["sla_met"] is False
    assert slow.json()["item"]["render_latency_ms"] != 950.0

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

    # Valid optimistic lock update increments version
    good_ver = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        json={
            "expected_version": 1,
            "status": "archived",
        },
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert good_ver.status_code == 200
    assert good_ver.json()["item"]["version"] == 2
    assert good_ver.json()["item"]["sla_met"] is False

    # SSE stream emits started and completed events
    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json=payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f24-sse",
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


def test_pdf_a_yields_explicit_branded_html_fallback(tmp_path: Path) -> None:
    client, owner, other = _make_app(tmp_path, production_router=True)
    headers = {"Authorization": f"Bearer {owner}", "Idempotency-Key": "artifact"}
    payload = {
        "template_name": "Quarterly Report",
        "brand_theme": "kestrel-dark",
        "export_format": "pdf_a",
        "render_latency_ms": 0,
        "sections": [{"heading": "Results", "body": "Revenue & margin"}],
    }
    created = client.post(ROUTE_PREFIX, json=payload, headers=headers)
    assert created.status_code == 201
    result = created.json()
    item = result["item"]
    assert item["job_state"] == "FALLBACK"
    assert item["render_latency_ms"] > 0
    assert item["sla_met"] is False
    assert item["degraded_fallback_used"] is True
    assert result["event"]["data"]["actual_export_format"] == "html"

    url = f"{ROUTE_PREFIX}/{item['id']}/artifact"
    assert client.get(url).status_code == 401
    denied = client.get(url, headers={"Authorization": f"Bearer {other}"})
    assert denied.status_code == 403
    downloaded = client.get(url, headers=headers)
    assert downloaded.status_code == 200
    assert downloaded.headers["content-type"] == "text/html; charset=utf-8"
    assert (
        downloaded.headers["content-disposition"]
        == 'attachment; filename="report.html"'
    )
    assert downloaded.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in downloaded.headers["content-security-policy"]
    assert '<html lang="en" data-format="html"' in downloaded.text
    assert "--brand-bg:#111827" in downloaded.text
    assert "Revenue &amp; margin" in downloaded.text
    assert (
        hashlib.sha256(downloaded.content).hexdigest()
        == item["deterministic_html_sha256"]
    )

    html_job = client.post(
        ROUTE_PREFIX,
        headers={**headers, "Idempotency-Key": "html"},
        json={**payload, "export_format": "html"},
    ).json()["item"]
    assert html_job["job_state"] == "RENDERED"
    assert html_job["degraded_fallback_used"] is False
    assert html_job["deterministic_html_sha256"] == item["deterministic_html_sha256"]
    deleted = client.delete(f"{ROUTE_PREFIX}/{item['id']}", headers=headers)
    assert deleted.status_code == 200
    assert client.get(url, headers=headers).status_code == 404


def test_result_fields_cannot_be_promoted_by_the_caller(tmp_path: Path) -> None:
    client, owner, _ = _make_app(tmp_path)
    headers = {"Authorization": f"Bearer {owner}", "Idempotency-Key": "immutable"}
    item = client.post(
        ROUTE_PREFIX,
        headers=headers,
        json={
            "template_name": "report",
            "brand_theme": "light",
            "export_format": "pdf",
        },
    ).json()["item"]
    url = f"{ROUTE_PREFIX}/{item['id']}"
    promoted = client.put(
        url,
        headers=headers,
        json={"expected_version": 1, "status": "rendered", "job_state": "RENDERED"},
    )
    assert promoted.status_code == 400
    assert client.get(url, headers=headers).json()["item"]["version"] == 1


def test_legacy_pdf_metadata_never_claims_a_pdf_exists(tmp_path: Path) -> None:
    client, owner, _ = _make_app(tmp_path)
    headers = {"Authorization": f"Bearer {owner}", "Idempotency-Key": "legacy"}
    item = client.post(
        ROUTE_PREFIX,
        headers=headers,
        json={
            "template_name": "report",
            "brand_theme": "light",
            "export_format": "pdf",
        },
    ).json()["item"]
    with sqlite3.connect(tmp_path / "batch05_f24.db") as conn:
        conn.execute(
            "UPDATE jervis_world_document_export_jobs_f24 "
            "SET payload_json = json_remove(payload_json, '$.actual_export_format'), "
            "job_state = 'RENDERED', status = 'rendered', render_latency_ms = 350, "
            "sla_met = 1, degraded_fallback_used = 0 WHERE id = ?",
            (item["id"],),
        )
    client, owner, _ = _make_app(tmp_path)
    url = f"{ROUTE_PREFIX}/{item['id']}"
    headers = {"Authorization": f"Bearer {owner}"}
    reopened = client.get(url, headers=headers).json()["item"]
    assert reopened["actual_export_format"] == "html"
    assert reopened["job_state"] == "FALLBACK"
    assert reopened["sla_met"] is False
    assert reopened["render_latency_ms"] is None
    assert client.get(f"{url}/artifact", headers=headers).content.startswith(
        b"<!DOCTYPE html>"
    )
