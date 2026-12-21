"""Isolated regression tests for R38-F25 (Batch 05)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch5_f25_routes import ROUTE_PREFIX as F25_PREFIX
from openjarvis.server.batch5_f25_routes import router as f25_router

TEST_SIGNING_SECRET = "test-signing-secret-must-be-32-chars-minimum"


def _make_app(tmp_path: Path) -> tuple[TestClient, str, str]:
    db_path = str(tmp_path / "batch05_main.db")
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
    app.include_router(f25_router)
    return TestClient(app), key_a, key_b


def test_f25_feature_flags_sticky_bucketing_and_rollout(tmp_path: Path) -> None:
    client, key_a, key_b = _make_app(tmp_path)
    assert client.get(F25_PREFIX).status_code == 401

    payload = {
        "flag_key": "new_agent_planner",
        "subject_key": "user-42",
        "rollout_pct": 100.0,
        "variants": ["control", "treatment"],
    }
    res1 = client.post(
        F25_PREFIX,
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f25-k1"},
    )
    assert res1.status_code == 201
    item1 = res1.json()["item"]
    assert item1["assigned_variant"] == "treatment"
    assert item1["sla_met"] is True
    item_id = item1["id"]

    # Deterministic sticky bucketing: same subject gets exact same bucket_value
    res2 = client.post(
        F25_PREFIX,
        json={**payload, "rollout_pct": 0.0},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f25-k2"},
    )
    assert res2.status_code == 201
    assert res2.json()["item"]["bucket_value"] == item1["bucket_value"]
    assert res2.json()["item"]["assigned_variant"] == "control"

    # Invalid force_variant returns 400
    bad = client.post(
        F25_PREFIX,
        json={**payload, "force_variant": "nonexistent"},
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f25-k3"},
    )
    assert bad.status_code == 400

    # Cross-tenant read denied
    assert (
        client.get(
            f"{F25_PREFIX}/{item_id}", headers={"Authorization": f"Bearer {key_b}"}
        ).status_code
        == 403
    )

    # SSE stream
    sse = client.post(
        f"{F25_PREFIX}/stream",
        json=payload,
        headers={"Authorization": f"Bearer {key_a}", "Idempotency-Key": "f25-sse"},
    )
    assert sse.status_code == 200
    assert "event: completed" in sse.text


def test_rollback_and_promotion_control_actual_variant(tmp_path: Path) -> None:
    client, owner, _ = _make_app(tmp_path)
    headers = {"Authorization": f"Bearer {owner}", "Idempotency-Key": "flag"}
    request = {
        "flag_key": "new_picker",
        "subject_key": "subject-7",
        "rollout_pct": 100,
        "variants": ["off", "alpha", "beta"],
        "force_variant": "alpha",
    }
    created = client.post(F25_PREFIX, json=request, headers=headers)
    assert created.status_code == 201
    first = created.json()["item"]
    url = f"{F25_PREFIX}/{first['id']}"
    client, new_owner, _ = _make_app(tmp_path)
    headers["Authorization"] = f"Bearer {new_owner}"
    adjusted = client.put(
        url, json={"expected_version": 1, "rollout_pct": 0}, headers=headers
    ).json()["item"]
    assert adjusted["assigned_variant"] == "alpha"
    rolled = client.put(
        url, json={"expected_version": 2, "status": "rolled_back"}, headers=headers
    )
    assert rolled.status_code == 200
    fallback = rolled.json()["item"]
    assert fallback["assigned_variant"] == "off"
    assert fallback["rollout_pct"] == 0
    assert fallback["bucket_value"] == first["bucket_value"]
    assert (
        client.put(
            url, json={"expected_version": 3, "rollout_pct": 25}, headers=headers
        ).status_code
        == 400
    )
    promoted = client.put(
        url, json={"expected_version": 3, "status": "promoted"}, headers=headers
    ).json()["item"]
    assert promoted["assigned_variant"] in {"alpha", "beta"}
    assert promoted["rollout_pct"] == 100
    assert promoted["bucket_value"] == first["bucket_value"]
    archived = client.put(
        url, json={"expected_version": 4, "status": "archived"}, headers=headers
    ).json()["item"]
    assert archived["assigned_variant"] == promoted["assigned_variant"]
    assert archived["eval_latency_ms"] == promoted["eval_latency_ms"]
    assert archived["sla_met"] == promoted["sla_met"]


def test_stream_is_unique_without_key_and_matches_http_errors(tmp_path: Path) -> None:
    client, owner, _ = _make_app(tmp_path)
    url = f"{F25_PREFIX}/stream"
    headers = {"Authorization": f"Bearer {owner}"}
    request = {"flag_key": "new_picker", "subject_key": "subject-7", "rollout_pct": 75}
    assert client.post(url, json=request, headers=headers).status_code == 200
    assert (
        client.post(
            url, json={**request, "subject_key": "subject-8"}, headers=headers
        ).status_code
        == 200
    )
    keyed = {**headers, "Idempotency-Key": "named"}
    initial = client.post(url, json=request, headers=keyed)
    assert initial.status_code == 200
    assert client.post(url, json=request, headers=keyed).text == initial.text
    conflict = client.post(url, json={**request, "rollout_pct": 20}, headers=keyed)
    assert conflict.status_code == 409
    assert conflict.headers["cache-control"] == "no-store"
    bad = client.post(
        url, json={**request, "force_variant": "unknown"}, headers=headers
    )
    assert bad.status_code == 400
    assert bad.headers["cache-control"] == "no-store"


def test_rollout_conflict_across_independent_workers(tmp_path: Path) -> None:
    app_a, owner_a, _ = _make_app(tmp_path)
    app_b, owner_b, _ = _make_app(tmp_path)
    keys = [owner_a, owner_b]
    apps = [app_a, app_b]

    def post(i: int) -> tuple[int, str]:
        response = apps[i].post(
            F25_PREFIX,
            headers={"Authorization": f"Bearer {keys[i]}", "Idempotency-Key": "same"},
            json={"flag_key": "new_view", "subject_key": "viewer", "rollout_pct": 100},
        )
        return response.status_code, response.json()["item"]["id"]

    with ThreadPoolExecutor(max_workers=2) as pool:
        a, b = list(pool.map(post, range(2)))
    assert sorted((a[0], b[0])) == [200, 201]
    assert a[1] == b[1]
    url = f"{F25_PREFIX}/{a[1]}"

    def update(i: int) -> int:
        return (
            apps[i]
            .put(
                url,
                headers={"Authorization": f"Bearer {keys[i]}"},
                json={"expected_version": 1, "status": ("rolled_back", "promoted")[i]},
            )
            .status_code
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(update, range(2))) == [200, 409]
