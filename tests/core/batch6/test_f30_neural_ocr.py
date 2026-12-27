"""Positive & negative integration tests for R38-F30 Neural OCR."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch6.f30_neural_ocr import (
    EVENT_TYPE_F30,
    render_markdown_table,
    select_ocr_engine,
)
from openjarvis.core.platform_auth import (
    PlatformAuthGuard,
    SQLiteAuthRepository,
)
from openjarvis.server.batch6_f30_routes import (
    ALIAS_PREFIX,
    ROUTE_PREFIX,
)
from openjarvis.server.batch6_f30_routes import router as f30_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch06_f30.db")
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
    app.include_router(f30_router)
    return TestClient(app), key_a, key_b


def test_confidence_routing_and_markdown_table() -> None:
    assert select_ocr_engine(0.95) == "tesseract"
    assert select_ocr_engine(0.90) == "tesseract"
    assert select_ocr_engine(0.89) == "surya"
    assert select_ocr_engine(0.75) == "surya"
    assert select_ocr_engine(0.74) == "paddle"
    assert select_ocr_engine(0.55) == "paddle"
    assert select_ocr_engine(0.54) == "minicpm_v"
    assert select_ocr_engine(0.0) == "minicpm_v"

    table = render_markdown_table(
        [
            ["Item", "Amount"],
            ["Widget | A", "$10.00"],
            ["Service"],
        ]
    )
    expected = (
        "| Item | Amount |\n| --- | --- |\n| Widget \\| A | $10.00 |\n| Service |  |"
    )
    assert table == expected
    assert render_markdown_table(None) == ""
    assert render_markdown_table([]) == ""


def test_f30_auth_lifecycle_bbox_idempotency_lock_tenant_and_sse(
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
        "attachment_name": "invoice_q4.pdf",
        "mime_type": "application/pdf",
        "page_count": 3,
        "confidence_score": 0.93,
        "word_boxes": [
            {"text": "Total", "x": 0.1, "y": 0.2, "w": 0.15, "h": 0.04},
            {"text": "1250.00", "x": 0.7, "y": 0.2, "w": 0.2, "h": 0.04},
        ],
        "table_rows": [["Line", "Cost"], ["Hosting", "1250.00"]],
        "ms_per_page": 110.5,
    }
    headers_a = {
        "Authorization": f"Bearer {key_a}",
        "Idempotency-Key": "f30-k1",
    }

    # Invalid bounding box coordinate returns 400 with Cache-Control: no-store
    bad_bbox = {
        **base_payload,
        "word_boxes": [{"text": "Bad", "x": 1.25, "y": 0.1, "w": 0.1, "h": 0.05}],
    }
    bbox_err = client.post(
        ROUTE_PREFIX,
        json=bad_bbox,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f30-bad-bbox",
        },
    )
    assert bbox_err.status_code == 400
    assert bbox_err.headers.get("cache-control") == "no-store"

    # Create item (201) -> tesseract fast-path, SLA met
    created = client.post(ROUTE_PREFIX, json=base_payload, headers=headers_a)
    assert created.status_code == 201
    body = created.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F30
    item = body["item"]
    item_id = item["id"]
    assert item["selected_engine"] == "tesseract"
    assert item["sla_met"] is True
    assert "| Hosting | 1250.00 |" in item["markdown_table"]

    # Idempotent replay on alias prefix returns 200
    replay = client.post(ALIAS_PREFIX, json=base_payload, headers=headers_a)
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == item_id

    # Idempotency conflict with different payload returns 409
    conflict = client.post(
        ROUTE_PREFIX,
        json={**base_payload, "confidence_score": 0.60},
        headers=headers_a,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"

    # Engine routing across surya, paddle, minicpm_v & SLA check
    cases = [
        ("f30-surya", 0.80, "surya", 179.9, True),
        ("f30-paddle", 0.62, "paddle", 180.0, False),
        ("f30-minicpm", 0.41, "minicpm_v", 320.0, False),
    ]
    for idem_key, conf, expected_engine, ms_pp, expected_sla in cases:
        resp = client.post(
            f"{ALIAS_PREFIX}/execute",
            json={
                **base_payload,
                "confidence_score": conf,
                "ms_per_page": ms_pp,
            },
            headers={
                "Authorization": f"Bearer {key_a}",
                "Idempotency-Key": idem_key,
            },
        )
        assert resp.status_code == 201
        rec = resp.json()["item"]
        assert rec["selected_engine"] == expected_engine
        assert rec["sla_met"] is expected_sla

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

    # Valid optimistic lock update re-routes engine and increments version
    good_ver = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        json={
            "expected_version": 1,
            "confidence_score": 0.50,
            "ms_per_page": 250.0,
            "status": "reviewed",
        },
        headers={"Authorization": f"Bearer {key_a}"},
    )
    assert good_ver.status_code == 200
    updated_item = good_ver.json()["item"]
    assert updated_item["version"] == 2
    assert updated_item["selected_engine"] == "minicpm_v"
    assert updated_item["sla_met"] is False
    assert updated_item["status"] == "reviewed"

    # SSE stream emits started and completed events
    sse = client.post(
        f"{ROUTE_PREFIX}/stream",
        json=base_payload,
        headers={
            "Authorization": f"Bearer {key_a}",
            "Idempotency-Key": "f30-sse",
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
