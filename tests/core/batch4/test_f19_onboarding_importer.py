"""Tests for R38-F19: Zero-Friction Importer & Interactive Templates."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch4.f19_onboarding_importer import (
    EVENT_TYPE_F19,
    OnboardingImporterRepository,
)
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch4_f19_routes import ALIAS_PREFIX, ROUTE_PREFIX, router


def _build_client(tmp_path: Path) -> tuple[TestClient, dict[str, str], dict[str, str]]:
    db_path = tmp_path / "f19_test.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    guard = PlatformAuthGuard(
        auth_repo,
        signing_secret="test-signing-secret-must-be-32-chars-minimum",
    )
    key_a = auth_repo.create_api_key(
        tenant_id="tenant-a",
        actor_id="alice",
        roles=("writer",),
    )
    key_b = auth_repo.create_api_key(
        tenant_id="tenant-b",
        actor_id="bob",
        roles=("writer",),
    )

    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.state.batch4_f19_repo = OnboardingImporterRepository(db_path)
    app.include_router(router)

    client = TestClient(app)
    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}
    return client, headers_a, headers_b


def _sample_payload() -> dict[str, Any]:
    return {
        "template_id": "starter-agents",
        "source_format": "json",
        "onboarding_step": "INIT",
        "records": [
            {"name": "planner", "role": "coordinator", "model": "gpt-4.1"},
            {"name": "coder", "role": "engineer", "model": "claude-sonnet-4"},
        ],
        "metadata": {"workspace": "demo"},
    }


def test_f19_unauthenticated_401_no_store(tmp_path: Path) -> None:
    client, _, _ = _build_client(tmp_path)
    resp = client.get(ROUTE_PREFIX)
    assert resp.status_code == 401
    assert resp.headers.get("cache-control") == "no-store"

    spoof = client.get(
        f"{ALIAS_PREFIX}/items",
        headers={
            "x-tenant-id": "tenant-a",
            "x-actor-id": "admin",
            "x-actor-roles": "admin",
        },
    )
    assert spoof.status_code == 401
    assert spoof.headers.get("cache-control") == "no-store"


def test_f19_progressive_transitions_and_invalid_400(tmp_path: Path) -> None:
    client, headers_a, _ = _build_client(tmp_path)
    health = client.get(f"{ALIAS_PREFIX}/health")
    assert health.status_code == 200
    assert health.json()["feature"] == "R38-F19"

    create = client.post(
        f"{ROUTE_PREFIX}/execute",
        headers={**headers_a, "Idempotency-Key": "idem-progress-1"},
        json=_sample_payload(),
    )
    assert create.status_code == 201
    body = create.json()
    assert body["created"] is True
    assert body["event"]["type"] == EVENT_TYPE_F19
    item = body["item"]
    item_id = item["id"]
    assert item["onboarding_step"] == "INIT"
    assert item["progress_pct"] == 20
    assert item["imported_count"] == 0
    assert item["validation_errors"] == []

    # Invalid skip transition INIT -> IMPORTED must return 400.
    bad_skip = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=headers_a,
        json={"expected_version": 1, "onboarding_step": "IMPORTED"},
    )
    assert bad_skip.status_code == 400
    assert bad_skip.headers.get("cache-control") == "no-store"
    assert bad_skip.json()["detail"]["code"] == "VALIDATION_ERROR"

    # INIT -> VALIDATED (50%)
    validated = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=headers_a,
        json={"expected_version": 1, "onboarding_step": "VALIDATED"},
    )
    assert validated.status_code == 200
    assert validated.json()["item"]["onboarding_step"] == "VALIDATED"
    assert validated.json()["item"]["progress_pct"] == 50
    assert validated.json()["item"]["version"] == 2

    # Invalid backward transition VALIDATED -> INIT must return 400.
    backward = client.put(
        f"{ROUTE_PREFIX}/{item_id}",
        headers=headers_a,
        json={"expected_version": 2, "onboarding_step": "INIT"},
    )
    assert backward.status_code == 400
    assert backward.headers.get("cache-control") == "no-store"

    # VALIDATED -> PREVIEWED (75%)
    previewed = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers=headers_a,
        json={"expected_version": 2, "onboarding_step": "PREVIEWED"},
    )
    assert previewed.status_code == 200
    assert previewed.json()["item"]["onboarding_step"] == "PREVIEWED"
    assert previewed.json()["item"]["progress_pct"] == 75
    assert previewed.json()["item"]["version"] == 3

    # PREVIEWED -> IMPORTED (100%)
    imported = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers=headers_a,
        json={"expected_version": 3, "onboarding_step": "IMPORTED"},
    )
    assert imported.status_code == 200
    imp_item = imported.json()["item"]
    assert imp_item["onboarding_step"] == "IMPORTED"
    assert imp_item["progress_pct"] == 100
    assert imp_item["imported_count"] == 2
    assert imp_item["status"] == "completed"
    assert imp_item["version"] == 4


def test_f19_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    client, headers_a, _ = _build_client(tmp_path)
    payload = _sample_payload()

    first = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-same"},
        json=payload,
    )
    assert first.status_code == 201
    assert first.json()["created"] is True

    replay = client.post(
        f"{ALIAS_PREFIX}/execute",
        headers={**headers_a, "Idempotency-Key": "idem-same"},
        json=payload,
    )
    assert replay.status_code == 200
    assert replay.json()["created"] is False
    assert replay.json()["item"]["id"] == first.json()["item"]["id"]

    mutated = _sample_payload()
    mutated["source_format"] = "yaml"
    conflict = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-same"},
        json=mutated,
    )
    assert conflict.status_code == 409
    assert conflict.headers.get("cache-control") == "no-store"
    assert conflict.json()["detail"]["code"] == "IDEMPOTENCY_CONFLICT"


def test_f19_optimistic_lock_cross_tenant_stream_and_delete(tmp_path: Path) -> None:
    client, headers_a, headers_b = _build_client(tmp_path)

    create = client.post(
        ROUTE_PREFIX,
        headers={**headers_a, "Idempotency-Key": "idem-lifecycle"},
        json=_sample_payload(),
    )
    assert create.status_code == 201
    item_id = create.json()["item"]["id"]

    # Cross-tenant isolation: read, update, delete all 403.
    assert client.get(f"{ROUTE_PREFIX}/{item_id}", headers=headers_b).status_code == 403
    assert (
        client.put(
            f"{ROUTE_PREFIX}/{item_id}",
            headers=headers_b,
            json={"expected_version": 1, "onboarding_step": "VALIDATED"},
        ).status_code
        == 403
    )
    assert (
        client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=headers_b).status_code == 403
    )

    # Optimistic lock update: v1 -> v2 succeeds, stale v1 -> 409.
    upd = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers=headers_a,
        json={"expected_version": 1, "onboarding_step": "VALIDATED"},
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2

    stale = client.put(
        f"{ALIAS_PREFIX}/items/{item_id}",
        headers=headers_a,
        json={"expected_version": 1, "onboarding_step": "PREVIEWED"},
    )
    assert stale.status_code == 409
    assert stale.headers.get("cache-control") == "no-store"
    assert stale.json()["detail"]["code"] == "VERSION_CONFLICT"

    # SSE stream endpoint.
    stream = client.post(
        f"{ROUTE_PREFIX}/stream",
        headers={**headers_a, "Idempotency-Key": "idem-stream-1"},
        json=_sample_payload(),
    )
    assert stream.status_code == 200
    assert "text/event-stream" in stream.headers.get("content-type", "")
    assert "event: started" in stream.text
    assert "event: completed" in stream.text

    # Delete and verify 404.
    deleted = client.delete(f"{ROUTE_PREFIX}/{item_id}", headers=headers_a)
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "id": item_id}
    assert client.get(f"{ROUTE_PREFIX}/{item_id}", headers=headers_a).status_code == 404


def test_raw_csv_preview_keeps_original_reviewed_rows(tmp_path: Path) -> None:
    client, auth, _ = _build_client(tmp_path)
    auth["Idempotency-Key"] = "raw-csv"
    payload = {
        "template_id": "knowledge-base",
        "source_format": "csv",
        "source_text": 'title,content\nGuide,"line one, line two"\n',
    }
    created = client.post(ROUTE_PREFIX, json=payload, headers=auth)
    assert created.status_code == 201
    item = created.json()["item"]
    assert item["payload"]["records"] == [
        {"title": "Guide", "content": "line one, line two"}
    ]
    assert "source_text" not in item["payload"]
    url = f"{ROUTE_PREFIX}/{item['id']}"
    for version, step in enumerate(("VALIDATED", "PREVIEWED"), 1):
        assert (
            client.put(
                url,
                headers=auth,
                json={"expected_version": version, "onboarding_step": step},
            ).status_code
            == 200
        )
    assert (
        client.put(
            url,
            headers=auth,
            json={
                "expected_version": 3,
                "onboarding_step": "IMPORTED",
                "records": [{"title": "Other", "content": "Not reviewed"}],
            },
        ).status_code
        == 400
    )
    done = client.put(
        url, headers=auth, json={"expected_version": 3, "onboarding_step": "IMPORTED"}
    )
    assert done.status_code == 200
    assert done.json()["item"]["imported_count"] == 1
    replay = client.post(ROUTE_PREFIX, json=payload, headers=auth)
    assert replay.status_code == 200
    assert replay.json()["item"]["id"] == item["id"]
    assert replay.json()["item"]["status"] == "completed"


def test_import_session_rejects_unvalidated_promotion(tmp_path: Path) -> None:
    client, auth, _ = _build_client(tmp_path)
    auth["Idempotency-Key"] = "no-shortcut"
    draft = _sample_payload()
    draft["records"] = [{}]
    assert (
        client.post(
            ROUTE_PREFIX, json={**draft, "onboarding_step": "PREVIEWED"}, headers=auth
        ).status_code
        == 400
    )
    created = client.post(ROUTE_PREFIX, json=draft, headers=auth)
    assert created.status_code == 201
    item_id = created.json()["item"]["id"]
    assert (
        client.put(
            f"{ROUTE_PREFIX}/{item_id}",
            json={"expected_version": 1, "onboarding_step": "VALIDATED"},
            headers=auth,
        ).status_code
        == 400
    )


@pytest.mark.parametrize(
    ("fmt", "raw"),
    [
        ("json", '{"title":"Guide","content":"Read this"}'),
        ("yaml", "- title: Guide\n  content: Read this"),
        ("markdown", "# Guide\n\nRead this"),
    ],
)
def test_raw_documents_normalize_to_same_record(
    tmp_path: Path, fmt: str, raw: str
) -> None:
    client, auth, _ = _build_client(tmp_path)
    auth["Idempotency-Key"] = f"raw-{fmt}"
    response = client.post(
        ROUTE_PREFIX,
        headers=auth,
        json={
            "source_format": fmt,
            "template_id": "knowledge-base",
            "source_text": raw,
        },
    )
    assert response.status_code == 201
    assert response.json()["item"]["payload"]["records"] == [
        {"title": "Guide", "content": "Read this"}
    ]


@pytest.mark.parametrize(
    ("fmt", "raw"),
    [
        ("csv", "title,content\nonly-one-cell"),
        ("json", '{"title":"Guide","title":"Other","content":"Read this"}'),
        ("yaml", "- &first {title: Guide, content: Read this}\n- *first"),
        ("markdown", "# No body"),
    ],
)
def test_malformed_raw_source_is_not_persisted(
    tmp_path: Path, fmt: str, raw: str
) -> None:
    client, auth, _ = _build_client(tmp_path)
    auth["Idempotency-Key"] = "raw-invalid"
    bad = client.post(
        ROUTE_PREFIX,
        headers=auth,
        json={
            "source_format": fmt,
            "template_id": "knowledge-base",
            "source_text": raw,
        },
    )
    assert bad.status_code == 400
    assert bad.headers["cache-control"] == "no-store"
    assert client.get(ROUTE_PREFIX, headers=auth).json()["items"] == []


def test_keyless_stream_does_not_conflict_with_other_imports(tmp_path: Path) -> None:
    client, auth, _ = _build_client(tmp_path)
    url = f"{ROUTE_PREFIX}/stream"
    payload = _sample_payload()
    assert client.post(url, headers=auth, json=payload).status_code == 200
    assert (
        client.post(
            url, headers=auth, json={**payload, "metadata": {"workspace": "second"}}
        ).status_code
        == 200
    )


def test_approved_knowledge_is_searchable_only_by_its_tenant(tmp_path: Path) -> None:
    client, owner, outsider = _build_client(tmp_path)
    owner["Idempotency-Key"] = "knowledge-doc"
    draft = client.post(
        ROUTE_PREFIX,
        headers=owner,
        json={
            "template_id": "knowledge-base",
            "source_format": "markdown",
            "source_text": "# Orchard guide\n\nQuince trees bloom in spring.",
        },
    ).json()["item"]
    item_path = f"{ROUTE_PREFIX}/{draft['id']}"
    search = f"{item_path}/knowledge"
    assert client.get(search, headers=owner, params={"q": "quince"}).status_code == 404
    recent = f"{ROUTE_PREFIX}/recent-knowledge"
    assert client.get(recent, headers=owner).json() == {"items": []}
    for version, step in enumerate(("VALIDATED", "PREVIEWED", "IMPORTED"), 1):
        result = client.put(
            item_path,
            headers=owner,
            json={"expected_version": version, "onboarding_step": step},
        )
        assert result.status_code == 200
    assert result.json()["item"]["indexed_knowledge_count"] == 1

    # The real FTS index and auth database survive a new app/repository instance.
    client, owner, outsider = _build_client(tmp_path)
    assert client.get(search, params={"q": "quince"}).status_code == 401
    assert (
        client.get(search, headers=outsider, params={"q": "quince"}).status_code == 403
    )
    assert client.get(recent).status_code == 401
    assert client.get(recent, headers=outsider).json() == {"items": []}
    listed = client.get(recent, headers=owner)
    assert listed.status_code == 200
    assert listed.headers["cache-control"] == "no-store"
    assert listed.json() == {
        "items": [
            {
                "id": draft["id"],
                "indexed_knowledge_count": 1,
                "updated_at": result.json()["item"]["updated_at"],
            }
        ]
    }
    found = client.get(search, headers=owner, params={"q": "quince"})
    assert found.headers["cache-control"] == "no-store"
    assert found.json()["items"] == [
        {"title": "Orchard guide", "excerpt": "Quince trees bloom in spring."}
    ]
    assert (
        client.get(search, headers=owner, params={"q": "missing"}).json()["items"] == []
    )
    (partition,) = tmp_path.glob("f19_test.sqlite3.onboarding-knowledge/*.sqlite3")
    missing = partition.with_suffix(".offline")
    partition.rename(missing)
    recovered = client.get(search, headers=owner, params={"q": "quince"})
    assert recovered.status_code == 200
    assert recovered.headers["cache-control"] == "no-store"
    assert recovered.json() == {
        "items": found.json()["items"],
        "search_mode": "reviewed_snapshot",
    }
    assert found.json()["search_mode"] == "indexed"
    assert not partition.exists()
    assert (
        client.get(
            search,
            headers=outsider,
            params={"q": "quince"},
        ).status_code
        == 403
    )
    assert client.get(
        search,
        headers=owner,
        params={"q": "unmatched"},
    ).json() == {"items": [], "search_mode": "reviewed_snapshot"}
    missing.rename(partition)
    assert client.delete(item_path, headers=owner).status_code == 200
    assert client.get(search, headers=owner, params={"q": "quince"}).status_code == 404
    assert client.get(recent, headers=owner).json() == {"items": []}


def test_search_fallback_is_bounded() -> None:
    from openjarvis.core.batch4._f19_knowledge import (
        ImportKnowledgeIndex,
        KnowledgeIndexUnavailable,
    )

    index = ImportKnowledgeIndex("unused-platform.sqlite3")
    with pytest.raises(KnowledgeIndexUnavailable):
        index.search_reviewed_snapshot(
            "import",
            [{"title": "Large", "content": "x" * 300_000}],
            "large",
        )


def test_interrupted_indexing_stays_private_and_resumes_without_duplicates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlite3

    from openjarvis.connectors.store import KnowledgeStore

    client, owner, _ = _build_client(tmp_path)
    owner["Idempotency-Key"] = "retry-index"
    response = client.post(
        ROUTE_PREFIX,
        headers=owner,
        json={
            "template_id": "knowledge-base",
            "source_format": "json",
            "records": [
                {"title": "One", "content": "Quince is in season."},
                {"title": "Two", "content": "Quince makes a good jam."},
            ],
        },
    )
    assert response.status_code == 201
    url = f"{ROUTE_PREFIX}/{response.json()['item']['id']}"
    for version, step in enumerate(("VALIDATED", "PREVIEWED"), 1):
        assert (
            client.put(
                url,
                headers=owner,
                json={"expected_version": version, "onboarding_step": step},
            ).status_code
            == 200
        )

    real_store = KnowledgeStore.store

    def fail_second(self, *args, **kwargs):
        if kwargs["title"] == "Two":
            raise sqlite3.OperationalError("test interruption")
        return real_store(self, *args, **kwargs)

    request = {"expected_version": 3, "onboarding_step": "IMPORTED"}
    with monkeypatch.context() as patch:
        patch.setattr(KnowledgeStore, "store", fail_second)
        failed = client.put(url, headers=owner, json=request)
    assert failed.status_code == 503
    assert failed.json()["detail"]["code"] == "KNOWLEDGE_INDEX_UNAVAILABLE"
    assert (
        client.get(url, headers=owner).json()["item"]["onboarding_step"] == "PREVIEWED"
    )
    assert (
        client.get(
            f"{url}/knowledge", headers=owner, params={"q": "quince"}
        ).status_code
        == 404
    )

    assert client.put(url, headers=owner, json=request).status_code == 200
    result = client.get(f"{url}/knowledge", headers=owner, params={"q": "quince"})
    assert sorted(hit["title"] for hit in result.json()["items"]) == ["One", "Two"]


def test_importer_exports_content_free_otlp_over_http(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
        ExportTraceServiceRequest,
    )
    from opentelemetry.proto.trace.v1.trace_pb2 import Status

    from openjarvis.server._f19_tracing import configure_importer_tracing

    records: list[tuple[str, bytes]] = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - standard handler hook
            payload = self.rfile.read(int(self.headers["Content-Length"]))
            records.append((self.path, payload))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_args: Any) -> None:
            pass

    monkeypatch.setenv("OTEL_TRACES_SAMPLER", "always_on")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_TRACES_COMPRESSION", "none")
    client, owner, outsider = _build_client(tmp_path)
    monkeypatch.delenv("OPENJARVIS_IMPORTER_OTLP_ENDPOINT", raising=False)
    configure_importer_tracing(client.app)
    assert not hasattr(client.app.state, "f19_tracer")

    with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as collector:
        worker = Thread(target=collector.serve_forever, daemon=True)
        worker.start()
        monkeypatch.setenv(
            "OPENJARVIS_IMPORTER_OTLP_ENDPOINT",
            f"http://127.0.0.1:{collector.server_port}/v1/traces",
        )
        configure_importer_tracing(client.app)
        try:
            with client:
                draft = client.post(
                    ROUTE_PREFIX,
                    headers={**owner, "Idempotency-Key": "trace-test"},
                    json={
                        "template_id": "knowledge-base",
                        "source_format": "markdown",
                        "source_text": (
                            "# Private title\n\ntraceprivatefruit is our crop."
                        ),
                    },
                )
                assert draft.status_code == 201
                item_id = draft.json()["item"]["id"]
                item = f"{ROUTE_PREFIX}/{item_id}"
                steps = ("VALIDATED", "PREVIEWED", "IMPORTED")
                for version, step in enumerate(steps, 1):
                    moved = client.put(
                        item,
                        headers=owner,
                        json={"expected_version": version, "onboarding_step": step},
                    )
                    assert moved.status_code == 200
                stale = client.put(
                    item,
                    headers=owner,
                    json={"expected_version": 1, "onboarding_step": "IMPORTED"},
                )
                assert stale.status_code == 409
                search = f"{item}/knowledge"
                params = {"q": "traceprivatefruit"}
                denied = client.get(search, headers=outsider, params=params)
                indexed = client.get(search, headers=owner, params=params)
                assert denied.status_code == 403
                assert indexed.status_code == 200
                (partition,) = tmp_path.glob(
                    "f19_test.sqlite3.onboarding-knowledge/*.sqlite3",
                )
                partition.rename(partition.with_suffix(".offline"))
                fallback = client.get(search, headers=owner, params=params)
                assert fallback.status_code == 200
                assert fallback.json()["search_mode"] == "reviewed_snapshot"
        finally:
            collector.shutdown()
            worker.join(timeout=5)

    assert records
    spans = []
    for path, blob in records:
        assert path == "/v1/traces"
        for sensitive in (
            "Private title",
            "traceprivatefruit",
            item_id,
            "tenant-a",
            owner["Authorization"],
            "trace-test",
        ):
            assert sensitive.encode() not in blob
        packet = ExportTraceServiceRequest.FromString(blob)
        spans.extend(
            span
            for resource in packet.resource_spans
            for scope in resource.scope_spans
            for span in scope.spans
        )
    assert all(not span.events for span in spans)
    statuses = [
        span.status.code for span in spans if span.name == "importer.transition"
    ]
    assert len(statuses) == 4
    assert statuses.count(Status.STATUS_CODE_ERROR) == 1
    assert [
        attr.value.string_value
        for span in spans
        if span.name == "importer.search"
        for attr in span.attributes
        if attr.key == "importer.search.mode"
    ] == ["indexed", "reviewed_snapshot"]
