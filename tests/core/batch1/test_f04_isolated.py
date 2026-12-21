"""Isolated regression tests for R38-F04 (Batch 01)."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from time import sleep
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.batch1 import f04_token_budget as budget_core
from openjarvis.core.platform_auth import PlatformAuthGuard, SQLiteAuthRepository
from openjarvis.server.batch1_f04_routes import (
    ROUTE_PREFIX as F04_PREFIX,
)
from openjarvis.server.batch1_f04_routes import (
    router as f04_router,
)


def _hdr(api_key: str, idem: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {api_key}"}
    if idem is not None:
        h["Idempotency-Key"] = idem
    return h


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, Any]:
    db_path = tmp_path / "batch1.sqlite3"
    auth_repo = SQLiteAuthRepository(db_path)
    secret = "test-signing-secret-0123456789abcdef0123456789abcdef"
    guard = PlatformAuthGuard(auth_repo, signing_secret=secret)

    alpha_admin = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice-admin",
        roles=["admin"],
    )
    alpha_reader = auth_repo.create_api_key(
        tenant_id="tenant-alpha",
        actor_id="alice-reader",
        roles=["reader"],
    )
    beta_admin = auth_repo.create_api_key(
        tenant_id="tenant-beta",
        actor_id="bob-admin",
        roles=["admin"],
    )

    app = FastAPI()
    app.state.platform_db_path = db_path
    app.state.platform_auth_guard = guard
    app.include_router(f04_router)

    client = TestClient(app)
    return {
        "client": client,
        "alpha_admin": alpha_admin,
        "alpha_reader": alpha_reader,
        "beta_admin": beta_admin,
    }


def test_f04_budget_exhaustion_429_and_immutable_ledger(
    env: dict[str, Any],
) -> None:
    client: TestClient = env["client"]
    alpha_admin: str = env["alpha_admin"]

    r1 = client.post(
        F04_PREFIX,
        headers=_hdr(alpha_admin, "k-f04-1"),
        json={"budget_tokens": 1000, "initial_consume_tokens": 400},
    )
    assert r1.status_code == 201
    bid = r1.json()["item"]["id"]

    # Exceeding budget returns 429
    r_over = client.put(
        f"{F04_PREFIX}/{bid}",
        headers=_hdr(alpha_admin),
        json={"expected_version": 1, "consume_tokens": 700},
    )
    assert r_over.status_code == 429

    # Valid consumption appends to ledger
    r_ok = client.put(
        f"{F04_PREFIX}/{bid}",
        headers=_hdr(alpha_admin),
        json={"expected_version": 1, "consume_tokens": 300},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["item"]["consumed_tokens"] == 700

    # Delete preserves immutable ledger (never refunds tokens)
    r_del = client.delete(f"{F04_PREFIX}/{bid}", headers=_hdr(alpha_admin))
    assert r_del.status_code == 200
    assert r_del.json()["ledger_preserved"] is True

    r_ldg = client.get(f"{F04_PREFIX}/items/{bid}/ledger", headers=_hdr(alpha_admin))
    assert r_ldg.status_code == 200
    assert r_ldg.json()["ledger_consumed_tokens"] == 700


def _budget_id(event):
    assert event.status_code == 200
    assert event.headers["content-type"].startswith("text/event-stream")
    started, completed = event.text.strip().split("\n\n")
    assert started.startswith("event: started\n")
    assert completed.startswith("event: completed\ndata: ")
    return json.loads(completed.split("\ndata: ", 1)[1])["id"]


def test_stream_keys_are_independent_unless_the_caller_replays(env):
    client = env["client"]
    url = f"{F04_PREFIX}/stream"
    actor = env["alpha_admin"]
    first = client.post(url, headers=_hdr(actor), json={"budget_tokens": 1000})
    second = client.post(url, headers=_hdr(actor), json={"budget_tokens": 1200})
    assert _budget_id(first) != _budget_id(second)
    headers = _hdr(actor, "repeat-stream")
    body = {"budget_tokens": 1000, "initial_consume_tokens": 40}
    initial = client.post(url, headers=headers, json=body)
    replay = client.post(url, headers=headers, json=body)
    assert _budget_id(initial) == _budget_id(replay)
    conflict = client.post(url, headers=headers, json={"budget_tokens": 2000})
    assert conflict.status_code == 409
    assert conflict.json()["detail"]["code"] == "IDEMPOTENCY_CONFLICT"
    over = client.post(
        url,
        headers=_hdr(actor),
        json={
            "budget_tokens": 1000,
            "initial_consume_tokens": 1001,
        },
    )
    assert over.status_code == 429
    assert over.json()["detail"]["code"] == "BUDGET_EXCEEDED"
    ledger = client.get(
        f"{F04_PREFIX}/items/{_budget_id(initial)}/ledger", headers=headers
    )
    assert ledger.json()["ledger_consumed_tokens"] == 40


def test_two_workers_cannot_double_debit_the_ledger(env, monkeypatch):
    first = env["client"]
    app = first.app
    second_app = FastAPI()
    second_app.state.platform_auth_guard = app.state.platform_auth_guard
    for worker in (app, second_app):
        worker.state.batch1_f04_repo = budget_core.TokenBudgetRepository(
            app.state.platform_db_path
        )
    second_app.include_router(f04_router)
    second = TestClient(second_app)
    headers = _hdr(env["alpha_admin"], "concurrent-budget")
    opening = first.post(
        F04_PREFIX,
        headers=headers,
        json={"budget_tokens": 100, "initial_consume_tokens": 40},
    )
    assert opening.status_code == 201
    budget_id = opening.json()["item"]["id"]
    barrier = Barrier(2)
    checksum = budget_core.sha256_hex

    def widen_update_window(data):
        sleep(0.2)
        return checksum(data)

    monkeypatch.setattr(budget_core, "sha256_hex", widen_update_window)

    def debit(client):
        barrier.wait(timeout=5)
        return client.put(
            f"{F04_PREFIX}/{budget_id}",
            headers=headers,
            json={"expected_version": 1, "consume_tokens": 60},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        a = pool.submit(debit, first)
        b = pool.submit(debit, second)
        winner, rejected = sorted([a.result(), b.result()], key=lambda r: r.status_code)
    ledger = first.get(f"{F04_PREFIX}/items/{budget_id}/ledger", headers=headers)
    assert ledger.json()["ledger_consumed_tokens"] == 100
    assert winner.status_code == 200
    assert winner.json()["item"]["consumed_tokens"] == 100
    assert winner.json()["item"]["version"] == 2
    assert rejected.status_code == 409
    assert rejected.json()["detail"]["code"] == "VERSION_CONFLICT"
